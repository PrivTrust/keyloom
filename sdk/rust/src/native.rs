use super::*;
use reqwest::{blocking::Client as HttpClient, Method, Url};
use std::{io::Read, path::PathBuf, time::Duration};
fn transport_error(error: &reqwest::Error) -> Error {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    let mut tls = false;
    while let Some(cause) = source {
        if cause.downcast_ref::<rustls::Error>().is_some() {
            tls = true;
            break;
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io.get_ref() {
                source = Some(inner);
                continue;
            }
        }
        source = cause.source();
    }
    Error::Api {
        status: 0,
        code: if error.is_timeout() {
            "timeout"
        } else if tls {
            "tls_failed"
        } else if error.is_connect() {
            "connect_failed"
        } else {
            "transport_error"
        }
        .into(),
    }
}
fn response_io_error(error: std::io::Error) -> Error {
    if let Some(inner) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<reqwest::Error>())
    {
        return transport_error(inner);
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    while let Some(cause) = source {
        if let Some(e) = cause.downcast_ref::<reqwest::Error>() {
            return transport_error(e);
        }
        source = cause.source();
    }
    Error::Api {
        status: 0,
        code: if error.kind() == std::io::ErrorKind::TimedOut
            || error.kind() == std::io::ErrorKind::WouldBlock
        {
            "timeout"
        } else {
            "transport_error"
        }
        .into(),
    }
}
#[derive(Clone)]
pub struct Options {
    pub unix_socket: Option<PathBuf>,
    pub timeout: Duration,
    pub allow_insecure_http: bool,
    pub allow_message_signing: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            unix_socket: None,
            timeout: Duration::from_secs(30),
            allow_insecure_http: false,
            allow_message_signing: false,
        }
    }
}
pub struct Client {
    base: String,
    token: Zeroizing<String>,
    token_provider: Option<std::sync::Arc<dyn Fn() -> Result<String> + Send + Sync>>,
    http: HttpClient,
    message: bool,
}
impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "keyloom_sdk::Client")
    }
}
impl Client {
    pub fn with_token_provider(
        base: &str,
        provider: impl Fn() -> Result<String> + Send + Sync + 'static,
        options: Options,
    ) -> Result<Self> {
        let mut client = Self::new(base, "credential-provider".into(), options)?;
        client.token_provider = Some(std::sync::Arc::new(provider));
        Ok(client)
    }
    pub fn new(base: &str, token: String, options: Options) -> Result<Self> {
        let mut u = Url::parse(base).map_err(|_| Error::Protocol)?;
        need(
            u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && (u.scheme() == "https"
                    || (u.scheme() == "http"
                        && (options.allow_insecure_http || options.unix_socket.is_some()))),
        )?;
        need(
            !token.is_empty()
                && token.len() <= 16384
                && token.bytes().all(|b| (33..=126).contains(&b))
                && !options.timeout.is_zero(),
        )?;
        let mut builder = HttpClient::builder()
            .timeout(options.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy();
        if let Some(path) = options.unix_socket {
            need(path.is_absolute())?;
            #[cfg(unix)]
            {
                builder = builder.unix_socket(path);
                u.set_scheme("http").map_err(|_| Error::Protocol)?;
            }
            #[cfg(not(unix))]
            return Err(Error::Protocol);
        }
        Ok(Self {
            base: u.as_str().trim_end_matches('/').to_owned(),
            token: Zeroizing::new(token),
            token_provider: None,
            http: builder.build().map_err(|_| Error::Protocol)?,
            message: options.allow_message_signing,
        })
    }
    fn request(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let token = Zeroizing::new(match &self.token_provider {
            Some(provider) => provider().map_err(|_| Error::Protocol)?,
            None => self.token.to_string(),
        });
        need(
            !token.is_empty()
                && token.len() <= 16384
                && token.bytes().all(|b| (33..=126).contains(&b)),
        )?;
        let mut r = self
            .http
            .request(method, format!("{}/v1{}", self.base, path))
            .bearer_auth(&*token)
            .header("Accept", "application/json");
        if let Some(b) = body {
            need(serde_json::to_vec(&b).map_err(|_| Error::Protocol)?.len() <= 100000)?;
            r = r.json(&b)
        };
        let response = r.send().map_err(|e| transport_error(&e))?;
        let status = response.status().as_u16();
        let mut raw = Vec::new();
        response
            .take(1048577)
            .read_to_end(&mut raw)
            .map_err(response_io_error)?;
        need(raw.len() <= 1048576)?;
        let value = serde_json::from_slice::<Value>(&raw);
        if status != 200 {
            let mut code = "http_error";
            if let Ok(v) = &value {
                let c = s(v, "error");
                if SERVICE_ERROR_CODES.contains(&c) {
                    code = c
                }
            };
            return Err(Error::Api {
                status,
                code: code.into(),
            });
        };
        let value = value.map_err(|_| Error::Protocol)?;
        need(value.is_object() && s(&value, "api_version") == "v1")?;
        Ok(value)
    }
    fn key_request(
        &self,
        method: Method,
        identifier: &str,
        suffix: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        self.request(method, &format!("/keys/{}{suffix}", id(identifier)?), body)
    }
    pub fn profiles(&self) -> Result<Value> {
        self.request(Method::GET, "/profiles", None)
    }
    fn profile(profile: &str, revision: Option<u32>) -> Result<Value> {
        let mut b = json!({"profile_id":profile});
        if let Some(r) = revision {
            need(r > 0)?;
            b["profile_revision"] = json!(r)
        };
        Ok(b)
    }
    pub fn create_key(&self, profile: &str, revision: Option<u32>) -> Result<Value> {
        self.request(
            Method::POST,
            "/keys",
            Some(Self::profile(profile, revision)?),
        )
    }
    pub fn register_public(
        &self,
        profile: &str,
        revision: Option<u32>,
        public_key: &[u8],
        replaces: Option<&str>,
    ) -> Result<Value> {
        need(public_key.len() == 1568)?;
        let mut b = Self::profile(profile, revision)?;
        b["public_key"] = json!(B64.encode(public_key));
        if let Some(old) = replaces {
            b["replaces"] = json!(id(old)?)
        };
        self.request(Method::POST, "/keys/register-public", Some(b))
    }
    pub fn get_key(&self, identifier: &str) -> Result<Value> {
        self.key_request(Method::GET, identifier, "", None)
    }
    pub fn rotate_key(
        &self,
        identifier: &str,
        profile: &str,
        revision: Option<u32>,
    ) -> Result<Value> {
        self.key_request(
            Method::POST,
            identifier,
            "/rotate",
            Some(Self::profile(profile, revision)?),
        )
    }
    pub fn disable_key(&self, identifier: &str) -> Result<Value> {
        self.key_request(Method::POST, identifier, "/disable", None)
    }
    pub fn delete_key(&self, identifier: &str) -> Result<Value> {
        self.key_request(Method::DELETE, identifier, "", None)
    }
    pub fn sign_digest(&self, identifier: &str, digest: &[u8]) -> Result<Value> {
        need([48, 64].contains(&digest.len()))?;
        self.key_request(
            Method::POST,
            identifier,
            "/sign-digest",
            Some(json!({"digest":B64.encode(digest)})),
        )
    }
    pub fn verify_digest(
        &self,
        identifier: &str,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<Value> {
        need([48, 64].contains(&digest.len()) && signature.len() == 4627)?;
        self.key_request(
            Method::POST,
            identifier,
            "/verify-digest",
            Some(json!({"digest":B64.encode(digest),"signature":B64.encode(signature)})),
        )
    }
    pub fn sign_message(&self, identifier: &str, message: &[u8]) -> Result<Value> {
        need(self.message)?;
        self.key_request(
            Method::POST,
            identifier,
            "/sign",
            Some(json!({"message":B64.encode(message)})),
        )
    }
    pub fn verify_message(
        &self,
        identifier: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<Value> {
        need(self.message)?;
        self.key_request(
            Method::POST,
            identifier,
            "/verify",
            Some(json!({"message":B64.encode(message),"signature":B64.encode(signature)})),
        )
    }
    pub fn encapsulate(&self, identifier: &str) -> Result<Value> {
        self.key_request(Method::POST, identifier, "/encapsulate", None)
    }
    pub fn decapsulate(&self, identifier: &str, ciphertext: &[u8]) -> Result<Value> {
        need(ciphertext.len() == 1568)?;
        self.key_request(
            Method::POST,
            identifier,
            "/decapsulate",
            Some(json!({"ciphertext":B64.encode(ciphertext)})),
        )
    }
    pub fn sign_document(&self, key: &Value, document: &[u8]) -> Result<Value> {
        let digest = hash_document(key, document)?;
        let sig = self.sign_digest(s(key, "key_id"), &digest)?;
        check_signature(key, &digest, &sig)?;
        Ok(sig)
    }
    pub fn verify_document(&self, key: &Value, document: &[u8], signature: &Value) -> Result<bool> {
        let digest = hash_document(key, document)?;
        let signature = check_signature(key, &digest, signature)?;
        let result = self.verify_digest(s(key, "key_id"), &digest, &signature)?;
        match_operation(key, &result)?;
        need(s(&result, "signature_format") == "pqc-digest-envelope-v1")?;
        result["valid"].as_bool().ok_or(Error::Protocol)
    }
    pub fn encrypt_document(&self, key: &Value, document: &[u8], aad: &[u8]) -> Result<Value> {
        validate_key(key, "local-encryption")?;
        need(document.len() <= MAX_OBJECT_BYTES && aad.len() <= 65535)?;
        encrypt_local(key, &self.encapsulate(s(key, "key_id"))?, document, aad)
    }
    pub fn decrypt_document(
        &self,
        key: &Value,
        packet: &Value,
        expected_aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        check_expected_aad(key, packet, expected_aad)?;
        need(s(key, "key_custody") == "service")?;
        decrypt_local(
            key,
            &self.decapsulate(
                s(key, "key_id"),
                &decode64(s(packet, "kem_ciphertext"), Some(1568))?,
            )?,
            packet,
            expected_aad,
        )
    }
}
