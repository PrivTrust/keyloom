//! Target-side enrollment, durable local pins and quarantined replication.
use super::{exchange, secret, write_private, Config};
use pqc_service::{
    admission::Binding,
    cluster::{
        authority::{
            enrollment::{
                self,
                activation::snapshot::publication::{
                    self,
                    service::{opening::Policies, Certificate},
                },
                application::installation::{self, recovery},
            },
            FoundingRoot,
        },
        provisioning::{ActivationReply, ChainReply, EnrollmentBundle, ServiceBundle},
    },
    configuration::Service,
    integrity::Identity,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, &'static str>;

struct Remote {
    config: Config,
    authorization: Zeroizing<String>,
    runtime: tokio::runtime::Runtime,
}
impl Remote {
    fn load(path: &Path) -> Result<Self> {
        let config: Config = read_json(path, 65536, false)?;
        let token = secret(
            config
                .operator_token_file
                .as_ref()
                .ok_or("source operator JWT file required")?,
        )?;
        let text = std::str::from_utf8(&token)
            .map_err(|_| "invalid source operator JWT")?
            .trim();
        if !(32..=16384).contains(&text.len()) || !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid source operator JWT");
        }
        Ok(Self {
            config,
            authorization: Zeroizing::new(format!("Bearer {text}")),
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "provisioning client runtime unavailable")?,
        })
    }
    fn call(&self, route: &str, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (status, bytes) = self.runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(35),
                exchange(
                    &self.config.operator_socket,
                    if route == "chain" { "GET" } else { "POST" },
                    &format!("cluster/membership/{route}"),
                    payload,
                    Some(self.authorization.as_str()),
                ),
            )
            .await
            .map_err(|_| "provisioning exchange timed out; preserve journal")?
        })?;
        if status != hyper::StatusCode::OK {
            // The fixed route and status aid recovery without exposing the
            // credential, request, snapshot or response body.
            eprintln!("source provisioning {route}: HTTP {}", status.as_u16());
            return Err("source provisioning refused; check identity, quorum, target and journal");
        }
        Ok(bytes)
    }
    fn chain(&self) -> Result<ChainReply> {
        ChainReply::parse(&self.call("chain", &[])?)
    }
    fn enrollment(&self, request: &enrollment::Request) -> Result<enrollment::Export> {
        let export = EnrollmentBundle::parse(&self.call("enrollment", &request.encode()?)?)?
            .into_export()?;
        export.enrollment.require_request(request)?;
        Ok(export)
    }
    fn activation(
        &self,
        request: &enrollment::activation::Request,
    ) -> Result<enrollment::activation::Grant> {
        ActivationReply::parse(&self.call("activation", &request.encode()?)?)?.into_grant()
    }
    fn refresh(
        &self,
        request: &pqc_service::cluster::service_activation::Request,
    ) -> Result<pqc_service::cluster::service_activation::Export> {
        ServiceBundle::parse(&self.call("refresh", &request.encode()?)?)?.into_export()
    }
}

fn private_directory(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| "provisioning directory unavailable")?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err("provisioning directory must be private and owned");
    }
    Ok(())
}
fn read_json<T: DeserializeOwned>(path: &Path, limit: u64, private: bool) -> Result<T> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "provisioning file unavailable")?;
    let meta = file
        .metadata()
        .map_err(|_| "provisioning file unavailable")?;
    if !meta.is_file()
        || meta.len() > limit
        || meta.nlink() != 1
        || meta.permissions().mode() & if private { 0o077 } else { 0o022 } != 0
        || (private && meta.uid() != rustix::process::geteuid().as_raw())
    {
        return Err("provisioning file custody or size invalid");
    }
    let mut bytes = vec![];
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "provisioning file read failed")?;
    if bytes.len() as u64 > limit {
        return Err("provisioning file exceeds bound");
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid provisioning file")
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Context {
    version: u32,
    database: PathBuf,
    root_sha384: String,
    manifest_sha384: String,
    key_id: String,
    target: Binding,
}
struct Journal {
    directory: PathBuf,
    _lock: File,
}
impl Journal {
    fn open(path: &Path, new: bool) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(|_| "provisioning journal parent unavailable")?;
        private_directory(&parent)?;
        let path = parent.join(
            path.file_name()
                .ok_or("provisioning journal directory name required")?,
        );
        if new {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map_err(|_| "new provisioning journal already exists or is unavailable")?;
        }
        private_directory(&path)?;
        let directory = path
            .canonicalize()
            .map_err(|_| "provisioning journal path unavailable")?;
        let lock_path = directory.join("journal.lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(new)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&lock_path)
            .map_err(|_| "provisioning journal lock unavailable")?;
        let meta = lock
            .metadata()
            .map_err(|_| "provisioning journal lock unavailable")?;
        if !meta.is_file()
            || meta.len() != 0
            || meta.nlink() != 1
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.permissions().mode() & 0o077 != 0
        {
            return Err("provisioning journal lock custody invalid");
        }
        fs2::FileExt::try_lock_exclusive(&lock)
            .map_err(|_| "provisioning journal already owned")?;
        if new {
            lock.sync_all()
                .map_err(|_| "provisioning journal durability uncertain")?;
            super::sync_parent(&lock_path)?;
            super::sync_parent(&directory)?;
        }
        Ok(Self {
            directory,
            _lock: lock,
        })
    }
    fn save<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        write_private(
            &self.directory.join(name),
            &serde_json::to_vec(value).map_err(|_| "provisioning record encoding failed")?,
        )
    }
    fn load<T: DeserializeOwned>(&self, name: &str) -> Result<T> {
        read_json(&self.directory.join(name), 65536, true)
    }
    fn has(&self, name: &str) -> Result<bool> {
        match std::fs::symlink_metadata(self.directory.join(name)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            _ => Err("provisioning journal status unavailable"),
        }
    }
}
fn origin(
    journal: &Journal,
    expected: &recovery::EnrollmentPin,
    config: &Service,
    identity: &Identity,
) -> Result<recovery::Recovered> {
    let path = journal.directory.join("origin");
    if std::fs::symlink_metadata(&path).is_ok() {
        return recovery::reconcile(
            &path,
            expected,
            identity,
            &config.registry,
            config.storage_cipher,
        );
    }
    // A complete hidden preparation may survive a lost rename acknowledgement.
    // Authenticate against the saved external enrollment, never a self pin.
    let mut result = None;
    for (count, entry) in std::fs::read_dir(&journal.directory)
        .map_err(|_| "provisioning journal inventory unavailable")?
        .enumerate()
    {
        if count >= 64 {
            return Err("provisioning journal inventory exceeds bound");
        }
        let entry = entry.map_err(|_| "provisioning journal inventory unavailable")?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".keyloom-learner-")
        {
            if let Ok(recovered) = recovery::reconcile(
                &entry.path(),
                expected,
                identity,
                &config.registry,
                config.storage_cipher,
            ) {
                if result.is_some() {
                    return Err("multiple complete pinned preparations; preserve evidence");
                }
                result = Some(recovered);
            }
        }
    }
    result.ok_or("no complete pinned preparation; preserve partial files and journal")
}

fn prepare(
    config: &Service,
    identity: Arc<Identity>,
    journal: &Journal,
    remote: &Remote,
    new: bool,
) -> Result<pqc_service::cluster::service_activation::Authorized> {
    let cluster = config.cluster.as_ref().ok_or("learner cluster required")?;
    let authority = cluster
        .authority
        .as_ref()
        .ok_or("independent founding root required")?;
    FoundingRoot::load(&authority.document_file, &authority.root_sha384)?;
    let (policy, identity_policy) =
        pqc_service::configuration::learner_policies(config, &identity)?;
    let manifest = cluster.manifest_with_trust(
        &policy,
        identity.verifier(),
        identity.audit_recipient().id(),
    )?;
    let destination = config
        .database
        .parent()
        .ok_or("learner database parent required")?;
    if config.database.file_name().and_then(|n| n.to_str()) != Some("application.sqlite")
        || cluster.directory != destination.join("raft")
    {
        return Err("learner paths must be ROOT/application.sqlite and ROOT/raft");
    }
    let expected_context = |target| Context {
        version: 1,
        database: config.database.clone(),
        root_sha384: authority.root_sha384.clone(),
        manifest_sha384: manifest.clone(),
        key_id: identity.key_id().into(),
        target,
    };
    let context: Context = if new {
        let reply = remote.chain()?;
        reply.verify(&authority.root_sha384, &manifest)?;
        let target = pqc_service::cluster::provisioning::target_binding(
            &reply.chain,
            &authority.root_sha384,
            &identity,
        )?;
        let context = expected_context(target);
        journal.save("context.json", &context)?;
        context
    } else {
        journal.load("context.json")?
    };
    if context != expected_context(context.target.clone()) {
        return Err("provisioning journal differs from local configuration or machine");
    }
    if !journal.has("enrollment-pin.json")? {
        let reply = remote.chain()?;
        reply.verify(&authority.root_sha384, &manifest)?;
        if pqc_service::cluster::provisioning::target_binding(
            &reply.chain,
            &authority.root_sha384,
            &identity,
        )? != context.target
        {
            return Err("provisioning target changed before enrollment");
        }
        let request = enrollment::Request::prepare(
            &reply.chain,
            &authority.root_sha384,
            &manifest,
            context.target.clone(),
            &identity,
            600,
        )?;
        let export = remote.enrollment(&request)?;
        let pin = export.enrollment.digest()?;
        let image = enrollment::Enrollment::parse_verified(
            &export.enrollment.encode()?,
            &pin,
            &authority.root_sha384,
            &manifest,
            &context.target,
            pqc_service::identity::now(),
        )?
        .validate_application(
            &export.snapshot,
            &identity,
            &config.registry,
            config.storage_cipher,
            pqc_service::identity::now(),
        )?;
        journal.save("enrollment-pin.json", &image.enrollment_pin()?)?;
        image.prepare_installation(&journal.directory.join("origin"), &identity)?;
    }
    let expected: recovery::EnrollmentPin = journal.load("enrollment-pin.json")?;
    if expected.root_sha384 != context.root_sha384
        || expected.manifest_sha384 != context.manifest_sha384
        || expected.target != context.target
    {
        return Err("saved enrollment differs from provisioning context");
    }
    let pin: installation::Pin = if journal.has("current-pin.json")? {
        journal.load("current-pin.json")?
    } else {
        let published = if std::fs::symlink_metadata(destination).is_ok() {
            publication::reconcile(
                destination,
                &expected,
                &identity,
                &config.registry,
                config.storage_cipher,
            )?
            .published()
            .root
            .pin
            .clone()
        } else {
            let pending =
                origin(journal, &expected, config, &identity)?.activation_request(&identity)?;
            let grant = remote.activation(pending.request())?;
            let refresh = pending
                .accept(&grant.encode()?, pqc_service::identity::now())?
                .snapshot_request(&identity)?;
            let export = remote.enrollment(refresh.request())?;
            refresh
                .accept(export, &identity, &config.registry, config.storage_cipher)?
                .publish(destination, &identity)?
                .root
                .pin
        };
        journal.save("current-pin.json", &published)?;
        published
    };
    if pin.root_sha384 != context.root_sha384
        || pin.manifest_sha384 != context.manifest_sha384
        || pin.target != context.target
    {
        return Err("saved current pin differs from provisioning context");
    }
    let opening = Certificate::load(&config.database, &pin, &identity, cluster)?.prepare_opening(
        cluster.clone(),
        &config.registry,
        config.storage_cipher,
        identity,
        Policies {
            cluster: &policy,
            identity_sha384: &identity_policy,
        },
    )?;
    let pending = opening.activation_request()?;
    let export = remote.refresh(pending.request())?;
    pending.accept(export)
}

pub(super) fn command(args: &[String], development: bool) -> Result<bool> {
    if args[0] == "membership-chain" {
        if args.len() != 4 {
            return Err("usage: membership-chain SOURCE_OPERATOR_CONFIG ROOT_SHA384 NEW_CHAIN");
        }
        let remote = Remote::load(Path::new(&args[1]))?;
        let reply = remote.chain()?;
        reply.verify(&args[2], &reply.manifest_sha384)?;
        write_private(Path::new(&args[3]), &reply.chain.encode()?)?;
        println!(
            "{}",
            serde_json::json!({"api_version":"v1","root_sha384":reply.root_sha384,"manifest_sha384":reply.manifest_sha384,"chain_sha384":reply.chain_sha384,"runtime_authorization":"none"})
        );
        return Ok(true);
    }
    let new = match args[0].as_str() {
        "learner-join" => true,
        "learner-resume" | "learner-run" | "learner-service" => false,
        _ => return Ok(false),
    };
    if args.len() != 4 {
        return Err("usage: learner-join|learner-resume|learner-run|learner-service TARGET_CONFIG SOURCE_OPERATOR_CONFIG JOURNAL_DIRECTORY");
    }
    // This command becomes a long-lived peer service. Install the same Linux
    // execution confinement as the daemon before creating any runtime threads.
    if cfg!(target_os = "linux") {
        pqc_service::platform::confine_execution()
            .map_err(|_| "learner execution confinement unavailable")?;
    }
    let config: Service = read_json(Path::new(&args[1]), 4 * 1024 * 1024, false)?;
    if !config.database.is_absolute()
        || !config
            .cluster
            .as_ref()
            .is_some_and(|c| c.directory.is_absolute())
    {
        return Err("learner storage paths must be absolute");
    }
    let identity = Arc::new(Identity::load(
        config
            .integrity
            .as_ref()
            .ok_or("target machine identity required")?,
    )?);
    let journal = Journal::open(Path::new(&args[3]), new)?;
    let remote = Remote::load(Path::new(&args[2]))?;
    let authorized = prepare(&config, identity, &journal, &remote, new)?;
    // Human authentication authorizes this ceremony, not the ongoing worker.
    // The running learner retains neither the credential holder nor HTTP tasks.
    drop(remote);
    if args[0] == "learner-service" {
        let plan = journal.directory.join("service-plan.json");
        let recorded = if journal.has("service-plan.json")? {
            authorized.resume_service_activation(&plan)?
        } else {
            let prepared = authorized.prepare_service_activation()?;
            write_private(&plan, &prepared.plan()?)?;
            prepared.record(&plan)?
        };
        pqc_service::service::run_enrolled(config, development, recorded)?;
        return Ok(true);
    }
    let learner = authorized.start_learner()?;
    println!(
        "{}",
        serde_json::json!({"api_version":"v1","state":"quarantined_learner_running","node_id":learner.status().node_id,"key_ready":false,"serving":false})
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "learner signal runtime unavailable")?;
    let stopped=runtime.block_on(async {
        let mut term=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|_| "learner termination handler unavailable")?;
        let interrupt=tokio::signal::ctrl_c();
        tokio::pin!(interrupt);
        loop {
            tokio::select! {
                result=&mut interrupt=>{result.map_err(|_| "learner interrupt handler unavailable")?;return Ok(());},
                _=term.recv()=>return Ok(()),
                _=tokio::time::sleep(Duration::from_millis(100))=>{
                    if learner.status().faulted {return Err("quarantined learner faulted; preserve state and journal");}
                }
            }
        }
    });
    let shutdown = learner.shutdown();
    stopped?;
    shutdown?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provisioning_journal_requires_private_parent_and_exclusive_real_lock() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("parent");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = parent.join("journal");
        assert!(Journal::open(&path, true).is_err());
        assert!(
            !path.exists(),
            "invalid parent must fail before journal creation"
        );

        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = Journal::open(&path, true).unwrap();
        assert!(Journal::open(&path, false).is_err());
        assert!(Journal::open(&path, true).is_err());
        drop(owner);
        let resumed = Journal::open(&path, false).unwrap();
        drop(resumed);

        let alias = parent.join("alias");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(Journal::open(&alias, false).is_err());
        let lock = path.join("journal.lock");
        std::fs::rename(&lock, path.join("old.lock")).unwrap();
        std::os::unix::fs::symlink(path.join("old.lock"), &lock).unwrap();
        assert!(Journal::open(&path, false).is_err());
    }
}
