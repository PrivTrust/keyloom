//! Host-side operator client; deliberately absent from the production image.
#![deny(unsafe_code)]
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, Request};
use hyper_util::rt::TokioIo;
use pqc_service::platform;
use serde::{Deserialize, Serialize};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
#[derive(Deserialize)]
struct Config {
    operator_socket: PathBuf,
    operator_token_file: PathBuf,
}
fn secret(path: &Path) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let m = std::fs::symlink_metadata(path).map_err(|_| "secret file unavailable")?;
    if !m.is_file() || m.len() > 4096 || m.permissions().mode() & 0o077 != 0 {
        return Err("secret file must be regular, <=4096 bytes, and mode 0600 or 0400");
    }
    Ok(Zeroizing::new(
        std::fs::read(path).map_err(|_| "secret read failed")?,
    ))
}
#[derive(Serialize)]
struct UnsealBody<'a> {
    wrapping_key: &'a str,
    initialize: bool,
}
#[derive(Deserialize, Serialize)]
enum Version {
    #[serde(rename = "v1")]
    V1,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Sealed,
    Unsealed,
    Sealing,
    Unsealing,
    Shutdown,
    Faulted,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ErrorCode {
    Unauthorized,
    InvalidLifecycleState,
    UnsealRejected,
    InvalidRequest,
    PayloadTooLarge,
    RequestTimeout,
    Unavailable,
    RateLimited,
    Overloaded,
    NotFound,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    api_version: Version,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<Phase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    initialized: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<ErrorCode>,
}
fn run() -> Result<(), &'static str> {
    platform::restrict_umask();
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    let insecure = args.iter().any(|a| a == "--insecure-development");
    args.retain(|a| a != "--insecure-development");
    if args.len() < 2 {
        return Err("usage: pqc-control status|seal CONFIG | unseal CONFIG WRAPPING_KEY_FILE [--initialize] [--insecure-development]");
    }
    if insecure {
        eprintln!("WARNING: operator client development-only memory protection bypass");
    } else {
        platform::harden().map_err(|_| "operator client memory protection unavailable")?;
    }
    let initialize = args.iter().any(|a| a == "--initialize");
    args.retain(|a| a != "--initialize");
    let command = args[0].as_str();
    if !["status", "seal", "unseal"].contains(&command)
        || ((command == "unseal" && args.len() != 3)
            || (command != "unseal" && (args.len() != 2 || initialize)))
    {
        return Err("invalid control arguments");
    }
    let config: Config =
        serde_json::from_slice(&std::fs::read(&args[1]).map_err(|_| "configuration unavailable")?)
            .map_err(|_| "invalid operator configuration")?;
    let token = secret(&config.operator_token_file)?;
    if !(32..=256).contains(&token.len()) || !token.iter().all(|b| b.is_ascii_graphic()) {
        return Err("invalid operator token");
    }
    let authorization = Zeroizing::new(format!(
        "Bearer {}",
        std::str::from_utf8(&token).map_err(|_| "invalid operator token")?
    ));
    drop(token);
    let payload = if command == "unseal" {
        let key = secret(Path::new(&args[2]))?;
        if key.len() != 32 {
            return Err("wrapping key must contain exactly 32 raw bytes");
        }
        let encoded = Zeroizing::new(B64.encode(&*key));
        Zeroizing::new(
            serde_json::to_vec(&UnsealBody {
                wrapping_key: &encoded,
                initialize,
            })
            .map_err(|_| "request encoding failed")?,
        )
    } else {
        Zeroizing::new(Vec::new())
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "client runtime unavailable")?;
    runtime.block_on(async {
        let stream = tokio::net::UnixStream::connect(&config.operator_socket)
            .await
            .map_err(|_| "operator socket unavailable")?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| "operator connection failed")?;
        let connection = tokio::spawn(connection);
        let request = Request::builder()
            .method(if command == "status" { "GET" } else { "POST" })
            .uri(format!("/v1/system/{command}"))
            .header("host", "localhost")
            .header("authorization", authorization.as_str())
            .header("content-type", "application/json")
            .body(Full::new(Bytes::copy_from_slice(&payload)))
            .map_err(|_| "request construction failed")?;
        // The encoded HTTP transport copies are protected by process hardening, not promised fully wiped.
        drop(payload);
        drop(authorization);
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(35),
            sender.send_request(request),
        )
        .await
        .map_err(|_| "control timeout; check status before retrying")?
        .map_err(|_| "operator request failed")?;
        let status = response.status();
        let body = http_body_util::Limited::new(response.into_body(), 4096)
            .collect()
            .await
            .map_err(|_| "operator response failed")?
            .to_bytes();
        let value: Reply =
            serde_json::from_slice(&body).map_err(|_| "invalid operator response")?;
        // Server response is only lifecycle state/errors, never key material.
        println!(
            "{}",
            serde_json::to_string(&value).map_err(|_| "invalid operator response")?
        );
        drop(sender);
        connection.abort();
        if status.is_success() {
            Ok(())
        } else {
            Err("operator rejected request; see status response")
        }
    })
}
fn main() {
    if let Err(error) = run() {
        eprintln!("control failed: {error}");
        std::process::exit(1);
    }
}
