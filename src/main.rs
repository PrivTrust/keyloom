use pqc_service::{
    api::{self, App, Principal},
    crypto,
    operator::{self, Operator},
    platform,
    profile::{identifier, Registry},
    store::Store,
};
use serde::Deserialize;
use sha2::{Digest, Sha384};
use std::{
    collections::BTreeSet,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};
use zeroize::Zeroizing;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Client {
    id: String,
    tenant: String,
    token_file: PathBuf,
    operations: BTreeSet<String>,
    profiles: BTreeSet<String>,
    requests_per_minute: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    socket: PathBuf,
    operator_socket: PathBuf,
    database: PathBuf,
    operator_token_file: PathBuf,
    #[serde(default)]
    wrapping_key_file: Option<PathBuf>,
    max_inflight: usize,
    registry: Registry,
    clients: Vec<Client>,
}
fn read_secret(path: &Path) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| "secret file unavailable")?;
    if !metadata.is_file() || metadata.len() > 4096 || metadata.permissions().mode() & 0o077 != 0 {
        return Err("secret file must be regular, at most 4096 bytes, and mode 0600 or 0400");
    }
    Ok(Zeroizing::new(
        std::fs::read(path).map_err(|_| "secret read failed")?,
    ))
}
struct SocketCleanup(PathBuf);
impl Drop for SocketCleanup {
    fn drop(&mut self) {
        if std::fs::remove_file(&self.0).is_err() {
            eprintln!("socket cleanup failed");
        }
    }
}
fn bind(path: &Path) -> Result<(std::os::unix::net::UnixListener, SocketCleanup), &'static str> {
    let listener = match std::os::unix::net::UnixListener::bind(path) {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            let metadata = std::fs::symlink_metadata(path).map_err(|_| "socket unavailable")?;
            if !metadata.file_type().is_socket() {
                return Err("socket path is not a socket; refusing replacement");
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    // DB ownership is already exclusive. Never remove a file, link, or live listener.
                    std::fs::remove_file(path).map_err(|_| "stale socket cleanup failed")?;
                    std::os::unix::net::UnixListener::bind(path)
                        .map_err(|_| "cannot bind socket after stale cleanup")?
                }
                _ => return Err("socket already has a live or inaccessible listener"),
            }
        }
        Err(_) => return Err("cannot bind socket"),
    };
    let cleanup = SocketCleanup(path.to_owned());
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| "cannot restrict socket permissions")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "cannot configure socket")?;
    Ok((listener, cleanup))
}
async fn stopped(mut rx: tokio::sync::watch::Receiver<bool>) {
    if !*rx.borrow() {
        let _ = rx.changed().await;
    }
}
fn run() -> Result<(), &'static str> {
    platform::restrict_umask();
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 2 && !(args.len() == 3 && args[2] == "--insecure-development") {
        return Err("usage: pqc-service CONFIG [--insecure-development]");
    }
    if args.len() == 3 {
        eprintln!("WARNING: development mode bypasses mandatory Linux memory hardening");
    } else {
        platform::harden().map_err(|_| "dump prevention or memory locking unavailable")?;
    }
    let started = Instant::now();
    {
        let _probe =
            Zeroizing::new(crypto::random::<32>().map_err(|_| "OS randomness unavailable")?);
    }
    eprintln!(
        "{{\"measurement\":\"rng_startup\",\"elapsed_us\":{}}}",
        started.elapsed().as_micros()
    );
    let config: Config =
        serde_json::from_slice(&std::fs::read(&args[1]).map_err(|_| "configuration unavailable")?)
            .map_err(|_| "invalid configuration")?;
    config.registry.validate()?;
    if !(4..=128).contains(&config.max_inflight) || config.clients.is_empty() {
        return Err("invalid capacity or clients");
    }
    if !config.socket.is_absolute() || !config.operator_socket.is_absolute() {
        return Err("socket paths must be absolute");
    }
    let api_dir = config
        .socket
        .parent()
        .ok_or("invalid API socket path")?
        .canonicalize()
        .map_err(|_| "API socket directory unavailable")?;
    let operator_dir = config
        .operator_socket
        .parent()
        .ok_or("invalid operator socket path")?
        .canonicalize()
        .map_err(|_| "operator socket directory unavailable")?;
    if api_dir.starts_with(&operator_dir)
        || operator_dir.starts_with(&api_dir)
        || std::fs::metadata(&operator_dir)
            .map_err(|_| "operator directory unavailable")?
            .permissions()
            .mode()
            & 0o077
            != 0
    {
        return Err("operator socket requires a separate private mode-0700 directory");
    }
    if config.wrapping_key_file.is_some() {
        eprintln!(
            "legacy wrapping_key_file setting is ignored; explicit operator unseal is required"
        );
    }
    let token = read_secret(&config.operator_token_file)?;
    let operator_hash: [u8; 48] = Sha384::digest(&*token).into();
    let operator = Arc::new(Operator::new(&token)?);
    drop(token);
    let mut principals = Vec::new();
    let allowed = [
        "profiles",
        "create",
        "public-key",
        "sign",
        "sign-digest",
        "verify-digest",
        "register-public",
        "verify",
        "encapsulate",
        "decapsulate",
        "rotate",
        "disable",
        "delete",
    ];
    let mut identities = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    for client in config.clients {
        if !identifier(&client.id)
            || !identifier(&client.tenant)
            || !identities.insert(client.id.clone())
            || client.requests_per_minute == 0
            || client.requests_per_minute > 100_000
            || client.operations.is_empty()
            || client
                .operations
                .iter()
                .any(|s| !allowed.contains(&s.as_str()))
            || client.profiles.is_empty()
            || client
                .profiles
                .iter()
                .any(|id| !config.registry.profiles.iter().any(|p| &p.id == id))
        {
            return Err("invalid client policy");
        }
        let token = read_secret(&client.token_file)?;
        if token.len() < 32 || token.len() > 256 || !token.iter().all(|b| b.is_ascii_graphic()) {
            return Err(
                "tokens must contain 32 to 256 ASCII non-whitespace bytes; no trailing newline",
            );
        }
        let token_hash: [u8; 48] = Sha384::digest(&*token).into();
        if token_hash == operator_hash || !hashes.insert(token_hash) {
            return Err("client and operator tokens must be unique and separate");
        }
        principals.push(Principal {
            id: client.id,
            tenant: client.tenant,
            token_hash,
            operations: client.operations,
            profiles: client.profiles,
            requests_per_minute: client.requests_per_minute,
            window: Mutex::new((Instant::now(), 0)),
        });
    }
    // No wrapping key file is opened or mounted here. Resident private-key access starts empty.
    let store = Store::sealed(&config.database, &config.registry)?;
    std::fs::set_permissions(&config.database, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| "cannot restrict database permissions")?;
    let app = Arc::new(App {
        registry: config.registry,
        store,
        principals,
        http_capacity: Arc::new(tokio::sync::Semaphore::new(config.max_inflight)),
        capacity: Arc::new(tokio::sync::Semaphore::new(config.max_inflight)),
        operation_lock: Default::default(),
    });
    let (listener, _api_cleanup) = bind(&config.socket)?;
    let (operator_listener, _operator_cleanup) = bind(&config.operator_socket)?;
    // Install before any worker threads or request handling. Linux development
    // mode also retains execution confinement; only non-Linux dev runs skip it.
    if cfg!(target_os = "linux") || args.len() != 3 {
        platform::confine_execution().map_err(|_| "execution confinement unavailable")?;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .map_err(|_| "cannot create runtime")?;
    runtime.block_on(async {
        let listener =
            tokio::net::UnixListener::from_std(listener).map_err(|_| "API socket setup failed")?;
        let operator_listener = tokio::net::UnixListener::from_std(operator_listener)
            .map_err(|_| "operator socket setup failed")?;
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|_| "signal setup failed")?;
        let (stop, rx) = tokio::sync::watch::channel(false);
        let admin_rx = rx.clone();
        let data_app = app.clone();
        let admin_app = app.clone();
        let mut data = tokio::spawn(async move {
            axum::serve(listener, api::router(data_app))
                .with_graceful_shutdown(stopped(rx))
                .await
        });
        let mut admin = tokio::spawn(async move {
            axum::serve(operator_listener, operator::router(admin_app, operator))
                .with_graceful_shutdown(stopped(admin_rx))
                .await
        });
        eprintln!(
            "ready: sealed; separate local API and operator sockets; explicit unseal required"
        );
        let (data_done, admin_done, healthy) = tokio::select! {
            r=&mut data=>(true,false,r.is_ok_and(|v|v.is_ok())),
            r=&mut admin=>(false,true,r.is_ok_and(|v|v.is_ok())),
            r=tokio::signal::ctrl_c()=>(false,false,r.is_ok()),
            _=term.recv()=>(false,false,true),
        };
        app.store.begin_shutdown();
        let _ = stop.send(true);
        operator::shutdown(app.clone()).await; // drains private work, then clears managed wrapping memory
        let mut okay = healthy;
        if !data_done {
            okay &= data.await.is_ok_and(|v| v.is_ok());
        }
        if !admin_done {
            okay &= admin.await.is_ok_and(|v| v.is_ok());
        }
        if okay {
            Ok(())
        } else {
            Err("listener or shutdown failed after sealing")
        }
    })
}
fn main() {
    if let Err(message) = run() {
        eprintln!("service failed: {message}");
        std::process::exit(1);
    }
}
