//! Bounded, single-hop customer dispatch over the authenticated voter channel.
use super::{peer_authority, transport, Node, Result};
use axum::{
    body::{to_bytes, Body},
    http::{header, HeaderName, HeaderValue, Request, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, Weak};
use tokio::{
    sync::Semaphore,
    time::{Duration, Instant},
};
use tower::ServiceExt;
use zeroize::{Zeroize, Zeroizing};

pub(super) const MAX_REQUEST: usize = 160_000;
pub(super) const MAX_RESPONSE: usize = 1_500_000;
const BODY_LIMIT: usize = 100_000;
const RESPONSE_LIMIT: usize = 1_048_576;
const HEADERS: [&str; 4] = [
    "content-type",
    "cache-control",
    "x-content-type-options",
    "x-request-id",
];

// This marker is never taken from a customer header or deserialized from a frame.
#[derive(Clone)]
pub(crate) struct Forwarded {
    pub deadline: Instant,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    version: u32,
    term: u64,
    budget_ms: u64,
    method: String,
    uri: String,
    authorization: String,
    content_type: Option<String>,
    body: String,
}
impl Drop for Call {
    fn drop(&mut self) {
        self.authorization.zeroize();
        self.body.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}
impl Drop for Reply {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

pub(super) struct Client {
    pub authority: peer_authority::Handle,
    pub tls: transport::Tls,
    pub incoming: Arc<Semaphore>,
    outgoing: Semaphore,
    pub(super) custody_incoming: Arc<Semaphore>,
    pub(super) custody_outgoing: Arc<Semaphore>,
    application: Mutex<Weak<crate::api::App>>,
}
impl Client {
    pub fn new(authority: peer_authority::Handle, tls: transport::Tls) -> Self {
        Self {
            authority,
            tls,
            incoming: Arc::new(Semaphore::new(8)),
            outgoing: Semaphore::new(8),
            custody_incoming: Arc::new(Semaphore::new(2)),
            custody_outgoing: Arc::new(Semaphore::new(2)),
            application: Mutex::new(Weak::new()),
        }
    }
    fn attach(&self, app: &Arc<crate::api::App>) -> Result<()> {
        let mut slot = self
            .application
            .lock()
            .map_err(|_| "customer attachment unavailable")?;
        if let Some(current) = slot.upgrade() {
            if !Arc::ptr_eq(&current, app) {
                return Err("customer attachment already owned");
            }
        }
        *slot = Arc::downgrade(app);
        Ok(())
    }
    pub(super) fn app(&self) -> Result<Arc<crate::api::App>> {
        self.application
            .lock()
            .map_err(|_| "customer attachment unavailable")?
            .upgrade()
            .ok_or("customer API not attached")
    }
}

impl Node {
    pub(crate) fn attach_customer_api(self: &Arc<Self>, app: &Arc<crate::api::App>) -> Result<()> {
        if !app
            .store
            .cluster()
            .is_some_and(|node| Arc::ptr_eq(&node, self))
        {
            return Err("customer API belongs to another voter");
        }
        self.customer
            .get()
            .ok_or("customer transport unavailable")?
            .attach(app)
    }
    pub(crate) fn customer_ready(&self) -> bool {
        let status = self.status();
        if status.faulted {
            return false;
        }
        if status.is_leader {
            return true;
        }
        let Some(client) = self.customer.get() else {
            return false;
        };
        let Some(leader) = status.leader_id else {
            return false;
        };
        client.app().is_ok() && client.authority.capture(leader).is_ok()
    }

    pub(crate) async fn forward_customer(
        &self,
        request: Request<Body>,
        deadline: Instant,
    ) -> std::result::Result<Response, StatusCode> {
        let client = self.customer.get().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let _permit = client
            .outgoing
            .try_acquire()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        let status = self.status();
        let leader = status
            .leader_id
            .filter(|id| *id != self.integrity.node_id())
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let capture = client
            .authority
            .capture(leader)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let (parts, body) = request.into_parts();
        let authorization = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if authorization.len() > 16_391 {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let content_type = parts
            .headers
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().map(str::to_owned))
            .transpose()
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if parts.uri.to_string().len() > 4096
            || content_type.as_ref().is_some_and(|v| v.len() > 256)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let body = tokio::time::timeout_at(deadline, to_bytes(body, BODY_LIMIT))
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        let body = Zeroizing::new(body.to_vec());
        let call = Call {
            version: 1,
            term: status.term,
            budget_ms: deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(15_000) as u64,
            method: parts.method.to_string(),
            uri: parts.uri.to_string(),
            authorization: authorization.to_owned(),
            content_type,
            body: B64.encode(&body),
        };
        let bytes =
            Zeroizing::new(serde_json::to_vec(&call).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?);
        if bytes.len() > MAX_REQUEST {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        // One attempt only. Loss of this response does not imply rollback.
        let bytes = tokio::time::timeout_at(
            deadline,
            transport::customer_call(&client.tls, &capture, &bytes),
        )
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let bytes = Zeroizing::new(bytes);
        let reply: Reply =
            serde_json::from_slice(&bytes).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let status =
            StatusCode::from_u16(reply.status).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !status.is_success() && !status.is_client_error() && !status.is_server_error() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let body = Zeroizing::new(
            B64.decode(&reply.body)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        );
        if body.len() > RESPONSE_LIMIT || reply.headers.len() > HEADERS.len() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let mut response = Response::new(Body::from(body.to_vec()));
        *response.status_mut() = status;
        for (name, value) in &reply.headers {
            if !HEADERS.contains(&name.as_str()) || value.len() > 256 {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            response.headers_mut().insert(
                HeaderName::try_from(name).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
                HeaderValue::try_from(value).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            );
        }
        Ok(response)
    }

    pub(super) async fn answer_customer(&self, raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let call: Call = serde_json::from_slice(raw).map_err(|_| "invalid customer frame")?;
        let status = self.status();
        if call.version != 1
            || !status.is_leader
            || status.faulted
            || call.term != status.term
            || call.budget_ms == 0
            || call.budget_ms > 15_000
            || call.uri.len() > 4096
            || call.authorization.len() > 16_391
            || call.content_type.as_ref().is_some_and(|v| v.len() > 256)
            || call.body.len() > BODY_LIMIT.div_ceil(3) * 4
        {
            return Err("customer forwarding admission refused");
        }
        let client = self
            .customer
            .get()
            .ok_or("customer transport unavailable")?;
        let app = client.app()?;
        if !app.store.is_available() {
            return Err("customer leader is sealed");
        }
        let uri: axum::http::Uri = call.uri.parse().map_err(|_| "invalid customer URI")?;
        if uri.scheme().is_some()
            || uri.authority().is_some()
            || !uri.path().starts_with("/v1/")
            || uri.path().starts_with("/v1/system/")
        {
            return Err("invalid customer route");
        }
        let body = Zeroizing::new(
            B64.decode(&call.body)
                .map_err(|_| "invalid customer body")?,
        );
        if body.len() > BODY_LIMIT {
            return Err("customer body exceeds bound");
        }
        let mut request = Request::builder()
            .method(call.method.as_str())
            .uri(uri)
            .header(header::AUTHORIZATION, call.authorization.as_str());
        if let Some(value) = &call.content_type {
            request = request.header(header::CONTENT_TYPE, value);
        }
        let mut request = request
            .body(Body::from(body.to_vec()))
            .map_err(|_| "invalid customer request")?;
        let deadline = Instant::now() + Duration::from_millis(call.budget_ms);
        request.extensions_mut().insert(Forwarded { deadline });
        let response = tokio::time::timeout_at(deadline, crate::api::router(app).oneshot(request))
            .await
            .map_err(|_| "customer dispatch timed out")?
            .map_err(|_| "customer dispatch failed")?;
        let status = response.status().as_u16();
        let headers = HEADERS
            .into_iter()
            .filter_map(|name| {
                response
                    .headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| (name.to_owned(), v.to_owned()))
            })
            .collect();
        let body =
            tokio::time::timeout_at(deadline, to_bytes(response.into_body(), RESPONSE_LIMIT))
                .await
                .map_err(|_| "customer response timed out")?
                .map_err(|_| "customer response exceeds bound")?;
        let body = Zeroizing::new(body.to_vec());
        serde_json::to_vec(&Reply {
            status,
            headers,
            body: B64.encode(&body),
        })
        .map(Zeroizing::new)
        .map_err(|_| "customer response unavailable")
    }
}
