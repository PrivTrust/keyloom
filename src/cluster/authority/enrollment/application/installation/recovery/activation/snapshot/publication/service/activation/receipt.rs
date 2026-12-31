//! Durable activation evidence under the original sealed owners. Publication
//! preserves quarantine and creates no Store, Node, listener or custody permit.
use super::*;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const DOMAIN: &str = "keyloom:enrolled-service-activation-receipt:v1";
const PREFIX: &str = "service-activation.";
const MAX_BYTES: usize = MAX_GRANT + 65536;
const MAX_PLAN: usize = MAX_BYTES + 65536;

/// Save independently before publishing the receipt. This is recovery evidence,
/// not a live-service authorization or a replacement for a fresh source grant.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationPin {
    version: u32,
    pub receipt_sha384: String,
    pub current: super::Pin,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    version: u32,
    current: super::Pin,
    database: PathBuf,
    grant: Grant,
    prepared_at: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    content: Content,
    proof: Proof,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: u32,
    pin: ActivationPin,
    receipt: Receipt,
}

/// Owns the already-validated sealed application and log while its independent
/// pin is saved. No files are written by preparation.
pub struct Prepared {
    authorized: Authorized,
    bytes: Vec<u8>,
    pin: ActivationPin,
}
/// A durably recorded activation attempt with a fresh current source grant.
/// Service subsystem attachment and controlled release remain separate steps.
pub struct Recorded {
    authorized: Authorized,
    receipt: Receipt,
    pin: ActivationPin,
}
/// Process-local startup authority derived only from a recorded receipt and a
/// fresh, installed source grant. It is never deserialized as a live permit.
pub(in crate::cluster) struct RuntimePermit {
    certificate: std::sync::Arc<Certificate>,
    identity: std::sync::Arc<Identity>,
    config: Config,
    path: PathBuf,
    // Public receipt only; every check still reads and compares the real file.
    receipt: std::sync::Arc<[u8]>,
    startup: std::sync::Mutex<Startup>,
}
enum Startup {
    Pending(Box<Grant>),
    Active,
}
impl RuntimePermit {
    pub(in crate::cluster) fn check_files(&self) -> Result<()> {
        self.certificate.require_pending_quarantine()?;
        self.certificate
            .require_context_for_store(&self.identity, &self.config)?;
        if read(&self.path, MAX_BYTES)?.as_slice() != self.receipt.as_ref() {
            return Err("managed service activation receipt changed");
        }
        Ok(())
    }
    pub(in crate::cluster) fn check_start(&self) -> Result<()> {
        self.check_start_with_clock(crate::identity::now)
    }
    fn check_start_with_clock(&self, now: impl Fn() -> u64) -> Result<()> {
        self.check_files()?;
        let startup = self
            .startup
            .lock()
            .map_err(|_| "service startup authorization unavailable")?;
        if let Startup::Pending(grant) = &*startup {
            window(grant.content.issued_at, grant.content.expires_at, now())?;
        }
        Ok(())
    }
    pub(in crate::cluster) fn check_running(&self) -> Result<()> {
        self.check_start()
    }
    pub(in crate::cluster) fn require_active(&self) -> Result<()> {
        self.check_files()?;
        if !matches!(
            *self
                .startup
                .lock()
                .map_err(|_| "service startup authorization unavailable")?,
            Startup::Active
        ) {
            return Err("managed service activation is not published");
        }
        Ok(())
    }
    pub(in crate::cluster) fn require_attachment(
        &self,
        root: &crate::admission::ApplicationRoot,
        file: &File,
    ) -> Result<()> {
        self.check_start()?;
        self.certificate
            .require_store_attachment(root, file, &self.identity, &self.config)
    }
    pub(in crate::cluster) fn check_read(&self, db: &Connection) -> Result<()> {
        self.check_files()?;
        self.certificate.require_read_role(db, &self.identity)
    }
    pub(in crate::cluster) fn activate(&self, node: &crate::cluster::Node) -> Result<()> {
        self.activate_with_clock(node, crate::identity::now)
    }
    fn activate_with_clock(
        &self,
        node: &crate::cluster::Node,
        now: impl Fn() -> u64,
    ) -> Result<()> {
        self.check_start_with_clock(&now)?;
        node.require_application_root(&self.certificate.root)?;
        node.key_preparation.observe_authority()?.revalidate()?;
        let mut startup = self
            .startup
            .lock()
            .map_err(|_| "service startup authorization unavailable")?;
        let Startup::Pending(grant) = &*startup else {
            return Err("service startup authorization already consumed");
        };
        window(grant.content.issued_at, grant.content.expires_at, now())?;
        // The grant and active state change under the same lock. A concurrent
        // worker can observe either a fresh pending grant or completed activation.
        *startup = Startup::Active;
        Ok(())
    }
    #[cfg(test)]
    pub(in crate::cluster) fn startup_expiry_for_test(&self) -> u64 {
        match &*self.startup.lock().unwrap() {
            Startup::Pending(grant) => grant.content.expires_at,
            Startup::Active => panic!("startup authorization already consumed"),
        }
    }
    #[cfg(test)]
    pub(in crate::cluster) fn check_at_for_test(&self, now: u64) -> Result<()> {
        self.check_start_with_clock(|| now)
    }
    #[cfg(test)]
    pub(in crate::cluster) fn activate_at_for_test(
        &self,
        node: &crate::cluster::Node,
        now: u64,
    ) -> Result<()> {
        self.activate_with_clock(node, || now)
    }
    #[cfg(test)]
    pub(in crate::cluster) fn activate_across_expiry_for_test(
        &self,
        node: &crate::cluster::Node,
        before: u64,
        after: u64,
    ) -> Result<()> {
        let used = std::cell::Cell::new(false);
        self.activate_with_clock(node, || if used.replace(true) { after } else { before })
    }
}

fn same<T: Serialize>(left: &T, right: &T) -> Result<bool> {
    Ok(
        serde_json::to_vec(left).map_err(|_| "activation encoding failed")?
            == serde_json::to_vec(right).map_err(|_| "activation encoding failed")?,
    )
}
fn directory(opening: &Opening) -> Result<&Path> {
    opening
        .certificate
        .application_path()
        .parent()
        .ok_or("activation receipt directory unavailable")
}
fn receipt_path(opening: &Opening, pin: &ActivationPin) -> Result<PathBuf> {
    let directory = directory(opening)?;
    let name = format!("{PREFIX}{}.json", pin.receipt_sha384);
    for (index, item) in std::fs::read_dir(directory)
        .map_err(|_| "activation receipt inventory unavailable")?
        .enumerate()
    {
        if index >= 128 {
            return Err("activation root inventory exceeds bounds");
        }
        let item = item.map_err(|_| "activation receipt inventory unavailable")?;
        let entry_name = item.file_name();
        if let Some(other) = entry_name.to_str() {
            if other.starts_with(PREFIX) && other != name {
                return Err("another activation operation retains evidence; preserve saved plans");
            }
        }
    }
    Ok(directory.join(name))
}
fn independent_plan(path: &Path, opening: &Opening) -> Result<Plan> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(|_| "activation pin directory unavailable")?;
    private_directory(&parent)?;
    if parent.starts_with(directory(opening)?) {
        return Err("activation pin must be retained outside the activated root");
    }
    let file = parent.join(path.file_name().ok_or("activation pin filename required")?);
    let plan: Plan =
        serde_json::from_slice(&read(&file, MAX_PLAN)?).map_err(|_| "activation plan invalid")?;
    let pin = &plan.pin;
    if plan.version != 1
        || pin.version != 1
        || !digest(&pin.receipt_sha384)
        || !same(&pin.current, &opening.certificate.pin)?
    {
        return Err("activation pin differs from the opened current root");
    }
    Ok(plan)
}
fn authenticate(opening: &Opening, pin: &ActivationPin, bytes: &[u8]) -> Result<Receipt> {
    if bytes.is_empty()
        || bytes.len() > MAX_BYTES
        || crate::identity::fingerprint(bytes) != pin.receipt_sha384
    {
        return Err("activation receipt differs from independent pin");
    }
    let receipt: Receipt =
        serde_json::from_slice(bytes).map_err(|_| "activation receipt invalid")?;
    let c = &receipt.content;
    if c.version != 1
        || c.database != opening.certificate.application_path()
        || !same(&c.current, &pin.current)?
        || !same(&c.current, &c.grant.content.request.content.pin)?
        || c.prepared_at > crate::identity::now().saturating_add(30)
        || serde_json::to_vec(&receipt).map_err(|_| "activation receipt invalid")? != bytes
    {
        return Err("activation receipt local context differs");
    }
    // The preparation time is part of the target's signed statement. This
    // authenticates historical source authorization, not present freshness.
    let authority = c.grant.authenticate(
        &c.grant.content.request,
        &c.current.root_sha384,
        &c.current.manifest_sha384,
        c.prepared_at,
    )?;
    if receipt.proof.node_id != opening.identity.node_id()
        || receipt.proof.key_id != opening.identity.key_id()
    {
        return Err("activation receipt target signer differs");
    }
    authority.verifier().verify_current(
        Purpose::MembershipPossession,
        authority.revision(),
        &frame(DOMAIN, c)?,
        &receipt.proof,
    )?;
    Ok(receipt)
}
fn require_floor(receipt: &Receipt, actual: &Observation) -> Result<()> {
    let granted = &receipt.content.grant.content;
    granted
        .chain
        .require_extension(&actual.chain, &receipt.content.current.root_sha384)?;
    let old = granted.head.stamp();
    let new = actual.head.stamp();
    if actual.applied_index < granted.index
        || new.sequence < old.sequence
        || (new.sequence == old.sequence && new.digest != old.digest)
        || (actual.applied_index == granted.index && new != old)
    {
        return Err("activation state predates or forks recorded release minimum");
    }
    Ok(())
}
fn publish_receipt(
    path: &Path,
    expected: &[u8],
    checkpoint: impl Fn(u8) -> Result<()>,
) -> Result<()> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = match options.create_new(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => options
            .create_new(false)
            .open(path)
            .map_err(|_| "activation receipt custody unavailable")?,
        Err(_) => return Err("activation receipt unavailable"),
    };
    let metadata = file
        .metadata()
        .map_err(|_| "activation receipt metadata unavailable")?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() > expected.len() as u64
    {
        return Err("activation receipt custody or bounds invalid");
    }
    let mut actual = Vec::new();
    (&mut file)
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut actual)
        .map_err(|_| "activation receipt read unavailable")?;
    if actual.len() as u64 != metadata.len() || !expected.starts_with(&actual) {
        return Err("activation receipt conflicts with saved operation; preserve evidence");
    }
    checkpoint(0)?;
    // Only complete an exact prefix of independently retained, authenticated
    // bytes. Never truncate or replace existing evidence, including on retry.
    file.write_all(&expected[actual.len()..])
        .map_err(|_| "activation receipt write uncertain")?;
    checkpoint(1)?;
    file.sync_all()
        .map_err(|_| "activation receipt durability uncertain")?;
    checkpoint(2)?;
    File::open(path.parent().ok_or("activation parent unavailable")?)
        .and_then(|file| file.sync_all())
        .map_err(|_| "activation receipt directory durability uncertain")?;
    checkpoint(3)
}
fn encoded(receipt: &Receipt) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(receipt).map_err(|_| "activation encoding failed")?;
    if bytes.len() > MAX_BYTES {
        return Err("activation receipt exceeds bounds");
    }
    Ok(bytes)
}

impl Authorized {
    pub fn prepare_service_activation(self) -> Result<Prepared> {
        let actual = self.observe()?;
        let content = Content {
            version: 1,
            current: self.opening.certificate.pin.clone(),
            database: self.opening.certificate.application_path().into(),
            grant: self.verified.grant.clone(),
            prepared_at: crate::identity::now(),
        };
        let authority = content
            .grant
            .content
            .chain
            .verify(&content.current.root_sha384)?;
        let proof = self.opening.identity.sign_current_with(
            authority.verifier(),
            Purpose::MembershipPossession,
            authority.revision(),
            &frame(DOMAIN, &content)?,
        )?;
        let receipt = Receipt { content, proof };
        require_floor(&receipt, &actual)?;
        let bytes = serde_json::to_vec(&receipt).map_err(|_| "activation encoding failed")?;
        if bytes.len() > MAX_BYTES {
            return Err("activation receipt exceeds bounds");
        }
        let pin = ActivationPin {
            version: 1,
            receipt_sha384: crate::identity::fingerprint(&bytes),
            current: self.opening.certificate.pin.clone(),
        };
        self.observe()?;
        Ok(Prepared {
            authorized: self,
            bytes,
            pin,
        })
    }

    /// Reconcile an existing receipt under independent pins and a NEW source
    /// challenge. An expired saved receipt cannot substitute for this owner.
    pub fn resume_service_activation(self, pin_file: &Path) -> Result<Recorded> {
        self.resume_with(pin_file, |_| Ok(()))
    }
    #[cfg(test)]
    pub(in crate::cluster) fn resume_service_activation_fault(
        self,
        pin_file: &Path,
        stage: u8,
    ) -> Result<Recorded> {
        self.resume_with(pin_file, |actual| {
            if actual == stage {
                Err("injected activation receipt publication failure")
            } else {
                Ok(())
            }
        })
    }
    fn resume_with(
        self,
        pin_file: &Path,
        checkpoint: impl Fn(u8) -> Result<()>,
    ) -> Result<Recorded> {
        let plan = independent_plan(pin_file, &self.opening)?;
        self.resume_plan(plan, checkpoint)
    }
    fn resume_plan(self, plan: Plan, checkpoint: impl Fn(u8) -> Result<()>) -> Result<Recorded> {
        let actual = self.observe()?;
        let pin = plan.pin;
        let bytes = encoded(&plan.receipt)?;
        let receipt = authenticate(&self.opening, &pin, &bytes)?;
        require_floor(&receipt, &actual)?;
        let path = receipt_path(&self.opening, &pin)?;
        publish_receipt(&path, &bytes, checkpoint)?;
        let recorded = Recorded {
            authorized: self,
            receipt,
            pin,
        };
        recorded.observe()?;
        Ok(recorded)
    }
}
impl Prepared {
    pub fn pin(&self) -> &ActivationPin {
        &self.pin
    }
    /// Persist the exact prepared receipt and its pin outside the current root
    /// before recording. A fresh owner can then finish an interrupted prefix
    /// without inventing a replacement receipt or signature.
    pub fn plan(&self) -> Result<Vec<u8>> {
        let plan = Plan {
            version: 1,
            pin: self.pin.clone(),
            receipt: serde_json::from_slice(&self.bytes).map_err(|_| "activation plan invalid")?,
        };
        let bytes = serde_json::to_vec(&plan).map_err(|_| "activation plan encoding failed")?;
        if bytes.len() > MAX_PLAN {
            return Err("activation plan exceeds bounds");
        }
        Ok(bytes)
    }
    pub fn record(self, pin_file: &Path) -> Result<Recorded> {
        self.record_with(pin_file, |_| Ok(()))
    }
    fn record_with(
        self,
        pin_file: &Path,
        checkpoint: impl Fn(u8) -> Result<()>,
    ) -> Result<Recorded> {
        self.authorized.observe()?;
        let plan = independent_plan(pin_file, &self.authorized.opening)?;
        if !same(&plan.pin, &self.pin)? || encoded(&plan.receipt)? != self.bytes {
            return Err("saved activation plan differs from prepared operation");
        }
        self.authorized.resume_plan(plan, checkpoint)
    }

    #[cfg(test)]
    pub(in crate::cluster) fn record_fault(self, pin_file: &Path, stage: u8) -> Result<Recorded> {
        self.record_with(pin_file, |actual| {
            if actual == stage {
                Err("injected activation receipt publication failure")
            } else {
                Ok(())
            }
        })
    }
}
impl Recorded {
    pub(crate) fn into_runtime(
        self,
        config: &crate::configuration::Service,
    ) -> Result<crate::cluster::managed::Parts> {
        self.observe()?;
        let path = receipt_path(&self.authorized.opening, &self.pin)?;
        let mut opening = self.authorized.opening;
        let cluster = config
            .cluster
            .as_ref()
            .ok_or("managed service cluster required")?;
        let database = config
            .database
            .parent()
            .ok_or("managed database parent required")?
            .canonicalize()
            .map_err(|_| "managed database parent unavailable")?
            .join(
                config
                    .database
                    .file_name()
                    .ok_or("managed database filename required")?,
            );
        opening
            .certificate
            .require_context_for_store(&opening.identity, cluster)?;
        if database != opening.certificate.application_path()
            || cluster.node_id != opening.config.node_id
            || cluster.cluster_id != opening.config.cluster_id
            || config.storage_cipher != opening.cipher
            || serde_json::to_vec(&config.registry).map_err(|_| "service registry invalid")?
                != serde_json::to_vec(&opening.registry).map_err(|_| "service registry invalid")?
        {
            return Err("managed service configuration differs from owned activation root");
        }
        let granted = &self.authorized.verified.grant.content;
        let certificate = std::sync::Arc::new(opening.certificate.with_minimum(
            granted.chain.clone(),
            granted.head.clone(),
            granted.index,
        )?);
        let mut log = opening.log;
        log.raise_service_minimum(certificate.clone())?;
        opening
            .store
            .refresh_enrolled_opening(&certificate, cluster, &opening.identity_policy)?;
        let lease = opening.store.application_lease()?;
        let receipt = read(&path, MAX_BYTES)?;
        if crate::identity::fingerprint(&receipt) != self.pin.receipt_sha384 {
            return Err("managed service activation receipt changed");
        }
        let permit = std::sync::Arc::new(RuntimePermit {
            certificate: certificate.clone(),
            identity: opening.identity.clone(),
            config: cluster.clone(),
            path,
            receipt: receipt.into(),
            startup: std::sync::Mutex::new(Startup::Pending(Box::new(
                self.authorized.verified.grant,
            ))),
        });
        permit.check_start()?;
        Ok(crate::cluster::managed::Parts {
            store: opening.store,
            starter: crate::cluster::managed::Starter::new(
                cluster.clone(),
                certificate,
                opening.identity_policy,
                opening.identity,
                log,
                lease,
                permit,
            ),
        })
    }
    pub fn pin(&self) -> &ActivationPin {
        &self.pin
    }
    pub fn observe(&self) -> Result<Observation> {
        let actual = self.authorized.observe()?;
        let path = receipt_path(&self.authorized.opening, &self.pin)?;
        // Construction authenticated this exact record. Checking its pinned
        // bytes again detects any substitution without reinterpreting changed
        // file contents as a new source of verification authority.
        if crate::identity::fingerprint(&read(&path, MAX_BYTES)?) != self.pin.receipt_sha384 {
            return Err("recorded activation receipt changed");
        }
        require_floor(&self.receipt, &actual)?;
        Ok(actual)
    }
    /// Return to restricted sealed preparation without granting service rights.
    pub fn into_authorized(self) -> Authorized {
        self.authorized
    }
}
