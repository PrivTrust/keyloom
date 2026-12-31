//! Shared daemon startup, policy attachment and listener lifecycle.
use crate::configuration::Service as Config;
use crate::{
    api::{self, App, Principal},
    crypto,
    operator::{self, Operator},
    platform,
    profile::identifier,
    store::Store,
};
use sha2::{Digest, Sha384};
use std::{
    collections::BTreeSet,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};
use zeroize::Zeroizing;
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
// Also stop an attached worker when startup fails before the listener loop.
struct RuntimeCleanup(Arc<App>);
impl Drop for RuntimeCleanup {
    fn drop(&mut self) {
        self.0.store.begin_shutdown();
        if let Some(node) = self.0.store.cluster() {
            node.shutdown();
        }
    }
}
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
pub fn run(args: Vec<String>) -> Result<(), &'static str> {
    platform::restrict_umask();
    if args.len() < 2
        || args[2..]
            .iter()
            .any(|s| !matches!(s.as_str(), "--insecure-development" | "--bootstrap-raft"))
        || args[2..].iter().collect::<BTreeSet<_>>().len() != args.len() - 2
    {
        return Err("usage: pqc-service CONFIG [--insecure-development] [--bootstrap-raft]");
    }
    let development = args[2..].iter().any(|s| s == "--insecure-development");
    let bootstrap = args[2..].iter().any(|s| s == "--bootstrap-raft");
    initialize_security(development)?;
    let config: Config =
        serde_json::from_slice(&std::fs::read(&args[1]).map_err(|_| "configuration unavailable")?)
            .map_err(|_| "invalid configuration")?;
    run_config(config, development, bootstrap, None)
}
/// Start an explicitly enrolled service. The supplied owner retains both real
/// component locks; ordinary startup never admits an imported root.
pub fn run_enrolled(
    config: Config,
    development: bool,
    activation: crate::cluster::service_activation::receipt::Recorded,
) -> Result<(), &'static str> {
    initialize_security(development)?;
    run_config(config, development, false, Some(activation))
}
fn initialize_security(development: bool) -> Result<(), &'static str> {
    platform::restrict_umask();
    if development {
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
    if cfg!(target_os = "linux") || !development {
        platform::confine_execution().map_err(|_| "execution confinement unavailable")?;
    }
    Ok(())
}
fn run_config(
    config: Config,
    development: bool,
    bootstrap: bool,
    activation: Option<crate::cluster::service_activation::receipt::Recorded>,
) -> Result<(), &'static str> {
    let managed = activation.is_some();
    config.registry.validate()?;
    let integrity = Arc::new(crate::integrity::Identity::load(
        config
            .integrity
            .as_ref()
            .ok_or("explicit machine integrity credentials are required")?,
    )?);
    let owned = activation
        .map(|recorded| recorded.into_runtime(&config))
        .transpose()?;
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
    let identity_mode = config.identity_file.is_some();
    if config.authorization_recovery && !identity_mode {
        return Err("authorization recovery requires identity mode");
    }
    if !identity_mode && !development {
        return Err("production requires identity_file; static credentials are development-only");
    }
    let (operator, operator_hash) = if identity_mode {
        if config.operator_token_file.is_some() {
            return Err("identity mode does not accept a server operator token file");
        }
        (
            Arc::new(Operator::with_identity_recovery(
                config.manual_unseal.clone(),
                config.authorization_recovery,
            )?),
            None,
        )
    } else {
        let token = read_secret(
            config
                .operator_token_file
                .as_ref()
                .ok_or("development operator token file required")?,
        )?;
        let hash: [u8; 48] = Sha384::digest(&*token).into();
        (
            Arc::new(Operator::with_policy(&token, config.manual_unseal.clone())?),
            Some(hash),
        )
    };
    let mut principals = Vec::new();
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
                .any(|s| !crate::configuration::client_operation(s))
            || client.profiles.is_empty()
            || client
                .profiles
                .iter()
                .any(|id| !config.registry.profiles.iter().any(|p| &p.id == id))
        {
            return Err("invalid client policy");
        }
        let token_hash = if identity_mode {
            if client.token_file.is_some() {
                return Err("identity mode workload bindings do not accept static token files");
            }
            [0; 48]
        } else {
            let token = read_secret(
                client
                    .token_file
                    .as_ref()
                    .ok_or("development client token file required")?,
            )?;
            if !(32..=256).contains(&token.len()) || !token.iter().all(|b| b.is_ascii_graphic()) {
                return Err("invalid development token");
            }
            let hash: [u8; 48] = Sha384::digest(&*token).into();
            if Some(hash) == operator_hash || !hashes.insert(hash) {
                return Err("client and operator tokens must be unique and separate");
            }
            hash
        };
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
    let (owned_store, starter) = match owned {
        Some(parts) => (Some(parts.store), Some(parts.starter)),
        None => (None, None),
    };
    let store = if let Some(store) = owned_store {
        store
    } else if let Some(cluster) = &config.cluster {
        Store::sealed_for_cluster(
            &config.database,
            &config.registry,
            config.storage_cipher,
            integrity.clone(),
            cluster,
        )?
    } else {
        Store::sealed_with_cipher(
            &config.database,
            &config.registry,
            config.storage_cipher,
            integrity.clone(),
        )?
    };
    if config.cluster.is_none() && store.requires_cluster()? {
        return Err(
            "clustered storage requires its Raft configuration; standalone serving is refused",
        );
    }
    std::fs::set_permissions(&config.database, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| "cannot restrict database permissions")?;
    let identities = if let Some(path) = config.identity_file {
        crate::identity::IdentityManager::load(
            path,
            principals.iter().map(|p| p.id.clone()).collect(),
            config.manual_unseal.shares(),
            config.manual_unseal.threshold(),
            &store,
        )?
    } else {
        Default::default()
    };
    let audit_publisher = config
        .audit_delivery_file
        .as_ref()
        .map(|path| crate::audit_publisher::Prepared::load(path, integrity.clone()))
        .transpose()?;
    let local_audit = config
        .local_audit_file
        .as_ref()
        .map(|path| {
            crate::local_audit::Prepared::load(
                path,
                integrity.clone(),
                config.storage_cipher,
                audit_publisher.as_ref(),
            )
        })
        .transpose()?;
    if let Some(local) = &local_audit {
        store.attach_local_audit(local.recorder())?;
    }
    let local_audit_policy = local_audit
        .as_ref()
        .map(|local| local.policy())
        .transpose()?;
    let cluster_policy = crate::configuration::cluster_policy(
        &config.registry,
        config.storage_cipher,
        &config.manual_unseal,
        audit_publisher.as_ref().map(|publisher| publisher.policy()),
        local_audit_policy,
        principals
            .iter()
            .map(|p| {
                crate::configuration::client_policy(
                    &p.id,
                    &p.tenant,
                    p.token_hash.as_slice(),
                    &p.operations,
                    &p.profiles,
                    p.requests_per_minute,
                )
            })
            .collect(),
    );
    let app = Arc::new(App {
        identities,
        registry: config.registry,
        store,
        principals,
        http_capacity: Arc::new(tokio::sync::Semaphore::new(config.max_inflight)),
        capacity: Arc::new(tokio::sync::Semaphore::new(config.max_inflight)),
        operation_lock: Default::default(),
    });
    let _runtime_cleanup = RuntimeCleanup(app.clone());
    if bootstrap && config.cluster.is_none() {
        return Err("Raft bootstrap requires cluster configuration");
    }
    if let Some(starter) = starter {
        starter.start(
            &app.store,
            &cluster_policy,
            &app.identities
                .policy_sha384()?
                .ok_or("managed service identities required")?,
            &integrity,
        )?;
    } else if let Some(cluster) = config.cluster {
        let node = if cluster.authority.is_some() {
            crate::cluster::Node::start_rooted(
                cluster,
                config.database.clone(),
                &cluster_policy,
                bootstrap,
                integrity.clone(),
                app.store.denial_collector(),
                &app.identities
                    .policy_sha384()?
                    .ok_or("rooted startup requires configured identities")?,
            )?
        } else {
            crate::cluster::Node::start(
                cluster,
                config.database.clone(),
                &cluster_policy,
                bootstrap,
                integrity.clone(),
                app.store.denial_collector(),
            )?
        };
        app.store.attach_cluster(node)?;
    }
    if let Some(node) = app.store.cluster() {
        node.attach_customer_api(&app)?;
    }
    if let Some(publisher) = &audit_publisher {
        publisher.validate_store(&app.store)?;
    } else {
        app.store.validate_audit_delivery_configuration(None)?;
    }
    if managed {
        app.store.sync_cluster_state()?;
        app.store
            .cluster()
            .ok_or("managed consensus owner missing")?
            .activate_enrolled_runtime()?;
    }
    let (listener, _api_cleanup) = bind(&config.socket)?;
    let (operator_listener, _operator_cleanup) = bind(&config.operator_socket)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .map_err(|_| "cannot create runtime")?;
    runtime.block_on(async {
        crate::identity::IdentityManager::start_key_refresh(&app);
        crate::cluster::start_monitor(&app);
        let listener =
            tokio::net::UnixListener::from_std(listener).map_err(|_| "API socket setup failed")?;
        let operator_listener = tokio::net::UnixListener::from_std(operator_listener)
            .map_err(|_| "operator socket setup failed")?;
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|_| "signal setup failed")?;
        let (stop, rx) = tokio::sync::watch::channel(false);
        let (local_stop,local_rx)=tokio::sync::watch::channel(false);
        let collector=app.store.denial_collector();
        let mut local_task=tokio::spawn(async move {
            match local_audit {
                Some(local)=>local.run(collector,local_rx).await,
                None=>{crate::local_audit::report_memory(collector,local_rx).await;Ok(())},
            }
        });
        let mut publishing = audit_publisher.map(|publisher| {
            tokio::spawn(publisher.run(app.clone(), rx.clone()))
        });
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
        if managed {
            println!("{}", serde_json::json!({"api_version":"v1","state":"managed_service_running",
                "sealed":app.store.state()=="sealed","serving":app.store.is_available(),
                "key_ready":app.store.cluster().is_some_and(|node|node.status().key_ready)}));
        }
        let (data_done, admin_done, publisher_done,local_done, healthy) = tokio::select! {
            r=&mut data=>(true,false,false,false,r.is_ok_and(|v|v.is_ok())),
            r=&mut admin=>(false,true,false,false,r.is_ok_and(|v|v.is_ok())),
            _=&mut local_task=>(false,false,false,true,false),
            _=async { match publishing.as_mut() { Some(task)=>{let _=task.await;}, None=>std::future::pending().await } }=>(false,false,true,false,false),
            r=tokio::signal::ctrl_c()=>(false,false,false,false,r.is_ok()),
            _=term.recv()=>(false,false,false,false,true),
        };
        app.store.begin_shutdown();
        let _ = stop.send(true);
        operator::shutdown(app.clone()).await; // drains private work, then clears managed wrapping memory
        let publisher_ok = if !publisher_done {
            match publishing { Some(task)=>task.await.is_ok_and(|result|result.is_ok()), None=>true }
        } else { false };
        if let Some(node) = app.store.cluster() {
            node.shutdown();
        }
        let mut okay = healthy && publisher_ok;
        if !data_done {
            okay &= data.await.is_ok_and(|v| v.is_ok());
        }
        if !admin_done {
            okay &= admin.await.is_ok_and(|v| v.is_ok());
        }
        let _=local_stop.send(true);
        okay &= if local_done {false}else{local_task.await.is_ok_and(|result|result.is_ok())};
        if okay {
            Ok(())
        } else {
            Err("listener or shutdown failed after sealing")
        }
    })
}
