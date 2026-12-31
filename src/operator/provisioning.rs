//! Authenticated private-plane transport for already committed learner instances.
use super::*;
use crate::{
    cluster::{authority::enrollment, provisioning::*, service_activation},
    identity::Authorization,
};
struct Buffered {
    bytes: axum::body::Bytes,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
impl AsRef<[u8]> for Buffered {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}
async fn bounded(
    control: Control,
    actor: Authorization,
    f: impl FnOnce(&App, &Operator, &Authorization) -> Result<serde_json::Value, StatusCode>
        + Send
        + 'static,
) -> Response {
    let Ok(permit) = control
        .operator
        .provisioning_capacity
        .clone()
        .try_acquire_owned()
    else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let response = membership::execute(control, actor, f).await;
    let (parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BUNDLE_BYTES).await else {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    };
    // The permit follows every clone of the actual response bytes, including
    // transport write buffers after the HTTP body itself has been consumed.
    let bytes = axum::body::Bytes::from_owner(Buffered {
        bytes,
        _permit: permit,
    });
    Response::from_parts(parts, axum::body::Body::from(bytes))
}

fn audited(
    app: &App,
    actor: &Authorization,
    operation: &str,
    request: &[u8],
) -> Result<(), StatusCode> {
    if !app
        .identities
        .revalidate_human_role(actor, crate::identity::Role::MembershipAdmin)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    app.store
        .audit(
            &json!({"timestamp":now(),"plane":"operator","caller":actor.id,
        "operation":operation,"request_sha384":crate::identity::fingerprint(request)}),
        )
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if !app
        .identities
        .revalidate_human_role(actor, crate::identity::Role::MembershipAdmin)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

pub(super) async fn chain(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
) -> Response {
    bounded(control, actor, |app, _, actor| {
        let reply = app
            .store
            .membership_chain()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !app
            .identities
            .revalidate_human_role(actor, crate::identity::Role::MembershipAdmin)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        serde_json::to_value(reply).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await
}
pub(super) async fn enrollment(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<enrollment::Request>,
) -> Response {
    bounded(control, actor, move |app, _, actor| {
        let bytes = request.encode().map_err(|_| StatusCode::BAD_REQUEST)?;
        let node = app.store.cluster().ok_or(StatusCode::CONFLICT)?;
        let reply = EnrollmentBundle::from_export(
            node.export_enrollment(&request)
                .map_err(|_| StatusCode::CONFLICT)?,
        )
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        audited(app, actor, "learner_enrollment_export", &bytes)?;
        serde_json::to_value(reply).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await
}
pub(super) async fn activation(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<enrollment::activation::Request>,
) -> Response {
    bounded(control, actor, move |app, _, actor| {
        let bytes = request.encode().map_err(|_| StatusCode::BAD_REQUEST)?;
        let node = app.store.cluster().ok_or(StatusCode::CONFLICT)?;
        let reply = ActivationReply::new(
            node.authorize_learner(&request)
                .map_err(|_| StatusCode::CONFLICT)?,
        );
        audited(app, actor, "learner_activation_authorized", &bytes)?;
        serde_json::to_value(reply).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await
}
pub(super) async fn refresh(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<service_activation::Request>,
) -> Response {
    bounded(control, actor, move |app, _, actor| {
        let bytes = request.encode().map_err(|_| StatusCode::BAD_REQUEST)?;
        let node = app.store.cluster().ok_or(StatusCode::CONFLICT)?;
        let reply =
            ServiceBundle::from_export(node.authorize_service(&request).map_err(|reason| {
                eprintln!(
                    "{}",
                    json!({"component":"learner_service_refresh",
                        "state":"refused","reason":reason})
                );
                StatusCode::CONFLICT
            })?)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        audited(app, actor, "learner_service_refresh_authorized", &bytes)?;
        serde_json::to_value(reply).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn provisioning_response_budget_follows_retained_bytes_after_body_consumption() {
        let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let permit = budget.clone().try_acquire_owned().unwrap();
        let bytes = axum::body::Bytes::from_owner(Buffered {
            bytes: axum::body::Bytes::from_static(b"bounded"),
            _permit: permit,
        });
        let body = axum::body::Body::from(bytes);
        let retained = axum::body::to_bytes(body, 128).await.unwrap();
        assert!(budget.clone().try_acquire_owned().is_err());
        let copy = retained.clone();
        drop(retained);
        assert!(budget.clone().try_acquire_owned().is_err());
        drop(copy);
        assert!(budget.try_acquire_owned().is_ok());
    }
}
