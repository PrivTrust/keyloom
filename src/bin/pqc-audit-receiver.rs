use pqc_service::{
    audit_receiver::Receiver,
    audit_transport::{ReceiverConfiguration, Server},
    integrity::{Identity, Trust},
    platform,
};
use serde_json::json;
use std::{collections::BTreeSet, path::Path, sync::Arc, time::Duration};
fn main() {
    platform::restrict_umask();
    if let Err(error) = run() {
        eprintln!(
            "{}",
            json!({"component":"audit_receiver","state":"failed","reason":error})
        );
        std::process::exit(1);
    }
}
fn run() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 2
        || args.len() > 4
        || args[2..].iter().any(|value| {
            !matches!(
                value.as_str(),
                "--initialize" | "--prune" | "--status" | "--insecure-development"
            )
        })
        || args[2..].iter().collect::<BTreeSet<_>>().len() != args.len() - 2
    {
        return Err(
            "usage: pqc-audit-receiver ABSOLUTE_CONFIG [--initialize|--prune|--status] [--insecure-development]",
        );
    }
    if args
        .iter()
        .filter(|a| matches!(a.as_str(), "--initialize" | "--prune" | "--status"))
        .count()
        > 1
    {
        return Err("initialization, pruning and status are separate operations");
    }
    let development = args[2..]
        .iter()
        .any(|value| value == "--insecure-development");
    if !development {
        platform::harden().map_err(|_| "receiver memory protections unavailable")?;
    }
    let config = ReceiverConfiguration::load(Path::new(&args[1]))?;
    let identity = Arc::new(Identity::load(&config.identity)?);
    let source = Trust::load(&config.producers.scope, &config.producers.trusted_keys_file)?;
    let mut archive = if args[2..].iter().any(|value| value == "--initialize") {
        Receiver::create_with_retention(
            &config.database,
            identity,
            source,
            config.limits,
            config.retention,
        )?
    } else {
        Receiver::open_with_retention(
            &config.database,
            identity,
            source,
            config.limits,
            config.retention,
        )?
    };
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "--prune" | "--status"))
    {
        let statistics = if args.iter().any(|a| a == "--prune") {
            archive.prune()?
        } else {
            archive.statistics()?
        };
        println!(
            "{}",
            json!({"statistics":statistics,"checkpoint":archive.checkpoint()?})
        );
        return Ok(());
    }
    let archive_database_id = archive.statistics()?.database_id;
    if !development {
        platform::confine_execution().map_err(|_| "receiver execution confinement unavailable")?;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(config.transport.max_connections.clamp(1, 128))
        .enable_all()
        .build()
        .map_err(|_| "receiver runtime unavailable")?;
    runtime.block_on(async move {
        let shutdown=shutdown_signal()?; tokio::pin!(shutdown);
        let server=Server::bind(config.transport,archive).await?;
        eprintln!("{}",json!({"component":"audit_receiver","state":"listening","address":server.address(),"database_id":archive_database_id}));
        let mut interval=tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                result=&mut shutdown=>{result?;break;},
                _=interval.tick()=>eprintln!("{}",json!({"component":"audit_receiver","state":"running","transport":server.statistics(),"archive":server.archive_statistics().await.ok()})),
            }
        }
        eprintln!("{}",json!({"component":"audit_receiver","state":"draining"}));
        let statistics=server.shutdown().await?;
        eprintln!("{}",json!({"component":"audit_receiver","state":"stopped","transport":statistics}));
        Ok(())
    })
}
type Shutdown =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), &'static str>> + Send>>;
fn shutdown_signal() -> Result<Shutdown, &'static str> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|_| "receiver shutdown signal unavailable")?;
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .map_err(|_| "receiver shutdown signal unavailable")?;
        Ok(Box::pin(async move {
            tokio::select! {
                value=term.recv()=>value.ok_or("receiver shutdown signal closed"),
                value=interrupt.recv()=>value.ok_or("receiver shutdown signal closed"),
            }
        }))
    }
    #[cfg(not(unix))]
    Ok(Box::pin(async {
        tokio::signal::ctrl_c()
            .await
            .map_err(|_| "receiver shutdown signal unavailable")
    }))
}
