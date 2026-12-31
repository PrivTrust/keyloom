//! Mandatory component admission. Genesis remains strict; a separate path-aware
//! verifier admits only fully proven original-source returns.
use crate::integrity::{Identity, Proof, Purpose, Trust};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
type Result<T> = std::result::Result<T, &'static str>;
pub const MAX_BYTES: u64 = 65536;
const DOMAIN: &str = "keyloom:component-admission:v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Service,
    LocalAudit,
    Receiver,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub version: u32,
    pub kind: Kind,
    pub scope: String,
    pub node_id: u64,
    pub instance_id: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    Active,
    Staged,
    SuccessorReady,
    Quiesced,
    Retired,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Content {
    pub version: u32,
    pub binding: Binding,
    pub anchor_sha384: String,
    pub trust_sha384: String,
    pub recipient_id: String,
    pub authority_epoch: u64,
    pub phase: Phase,
    pub revision: u64,
    pub predecessor_sha384: Option<String>,
    pub predecessor_instance_id: Option<String>,
    pub operation_sha384: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    pub content: Content,
    pub proof: Proof,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceAnchor {
    pub version: u32,
    pub admission: Binding,
}
/// Process-local identity of an opened application file and verified admission.
/// Public data only; never deserialized as a claim of voting ownership.
#[derive(Clone)]
pub(crate) struct ApplicationRoot {
    path: PathBuf,
    device: u64,
    inode: u64,
    admission: Binding,
}
/// Retains the actual flock-bearing open file description. An application
/// identity alone does not keep another opener from acquiring its lock.
pub(crate) struct ApplicationLease {
    root: ApplicationRoot,
    anchor: File,
}
impl ApplicationLease {
    pub(crate) fn capture(root: &ApplicationRoot, anchor: &File) -> Result<Self> {
        let lease = Self {
            root: root.clone(),
            anchor: anchor
                .try_clone()
                .map_err(|_| "application lock lease unavailable")?,
        };
        lease.require_root(root)?;
        fs2::FileExt::try_lock_exclusive(&lease.anchor)
            .map_err(|_| "application lock lease is not exclusively owned")?;
        lease.require_root(root)?;
        Ok(lease)
    }
    pub(crate) fn require_root(&self, root: &ApplicationRoot) -> Result<()> {
        self.root.require_same(root)?;
        let held = self
            .anchor
            .metadata()
            .map_err(|_| "application lock lease unavailable")?;
        let current = std::fs::symlink_metadata(self.root.path().with_extension("sqlite.lock"))
            .map_err(|_| "application lock path unavailable")?;
        ApplicationRoot::protected(&held)?;
        ApplicationRoot::protected(&current)?;
        if held.dev() != current.dev() || held.ino() != current.ino() {
            return Err("application lock lease was replaced");
        }
        Ok(())
    }
    pub(crate) fn require_current(&self) -> Result<()> {
        self.require_root(&self.root)
    }
}
impl ApplicationRoot {
    pub(crate) fn capture(path: &Path, file: &File, admission: Binding) -> Result<Self> {
        admission.validate(Kind::Service, &admission.scope, admission.node_id)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let path = parent
            .canonicalize()
            .map_err(|_| "application directory unavailable")?
            .join(path.file_name().ok_or("invalid application path")?);
        let metadata = file
            .metadata()
            .map_err(|_| "opened application unavailable")?;
        Self::protected(&metadata)?;
        let root = Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
            admission,
        };
        root.require_current()?;
        Ok(root)
    }
    #[cfg(test)]
    pub(crate) fn open(path: &Path, identity: &Identity) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| "application file unavailable")?;
        Self::capture(path, &file, admit_service(path, identity)?)
    }
    fn protected(metadata: &std::fs::Metadata) -> Result<()> {
        if !metadata.is_file()
            || metadata.len() == 0
            || metadata.nlink() != 1
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err("application file must be a protected owned regular file");
        }
        Ok(())
    }
    pub(crate) fn require_current(&self) -> Result<()> {
        let metadata = std::fs::symlink_metadata(&self.path)
            .map_err(|_| "application file no longer available")?;
        Self::protected(&metadata)?;
        if metadata.dev() != self.device || metadata.ino() != self.inode {
            return Err("opened application file was replaced");
        }
        Ok(())
    }
    pub(crate) fn require_same(&self, other: &Self) -> Result<()> {
        self.require_current()?;
        other.require_current()?;
        if self.device != other.device
            || self.inode != other.inode
            || self.admission != other.admission
        {
            return Err("consensus application root does not match opened store");
        }
        Ok(())
    }
    pub(crate) fn admission(&self) -> &Binding {
        &self.admission
    }
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}
fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Binding {
    pub(crate) fn new(kind: Kind, owner: &Identity) -> Result<Self> {
        Ok(Self {
            version: 1,
            kind,
            scope: owner.scope().into(),
            node_id: owner.node_id(),
            instance_id: crate::crypto::random::<16>()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        })
    }
    pub(crate) fn validate(&self, kind: Kind, scope: &str, node: u64) -> Result<()> {
        if self.version != 1
            || self.kind != kind
            || self.scope != scope
            || self.node_id != node
            || !hex(&self.instance_id, 32)
        {
            return Err("admission binding does not match component identity");
        }
        Ok(())
    }
}
impl Guard {
    fn frame(content: &Content) -> Result<Vec<u8>> {
        serde_json::to_vec(&(DOMAIN, content)).map_err(|_| "admission framing failed")
    }
    pub(crate) fn active(binding: Binding, anchor: &[u8], owner: &Identity) -> Result<Self> {
        let content = Content {
            version: 1,
            binding,
            anchor_sha384: crate::identity::fingerprint(anchor),
            trust_sha384: owner.verifier().trust_digest().into(),
            recipient_id: owner.audit_recipient().id().into(),
            authority_epoch: 0,
            phase: Phase::Active,
            revision: 0,
            predecessor_sha384: None,
            predecessor_instance_id: None,
            operation_sha384: None,
        };
        Self::sign(content, owner)
    }
    pub(crate) fn staged(
        binding: Binding,
        anchor: &[u8],
        owner: &Identity,
        epoch: u64,
        operation: &str,
        previous: &[u8],
    ) -> Result<Self> {
        let before = Self::parse(previous)?;
        before.verify(owner.verifier(), false)?;
        before.require_active_predecessor()?;
        binding.validate(
            before.content.binding.kind,
            &before.content.binding.scope,
            before.content.binding.node_id,
        )?;
        if binding.instance_id == before.content.binding.instance_id {
            return Err("staged admission must have a new root instance");
        }
        let content = Content {
            version: 1,
            binding,
            anchor_sha384: crate::identity::fingerprint(anchor),
            trust_sha384: owner.verifier().trust_digest().into(),
            recipient_id: owner.audit_recipient().id().into(),
            authority_epoch: epoch,
            phase: Phase::Staged,
            revision: 0,
            predecessor_sha384: Some(crate::identity::fingerprint(previous)),
            predecessor_instance_id: Some(before.content.binding.instance_id),
            operation_sha384: Some(operation.into()),
        };
        Self::sign(content, owner)
    }
    pub(crate) fn verify_staged(
        &self,
        previous: &[u8],
        anchor: &[u8],
        trust: &Trust,
        recipient: &str,
        epoch: u64,
        operation: &str,
    ) -> Result<()> {
        let before = Self::parse(previous)?;
        before.verify(trust, false)?;
        before.require_active_predecessor()?;
        self.content.binding.validate(
            before.content.binding.kind,
            &before.content.binding.scope,
            before.content.binding.node_id,
        )?;
        self.bind(&self.content.binding, anchor, trust, recipient)?;
        if self.content.phase != Phase::Staged
            || self.content.revision != 0
            || self.content.authority_epoch != epoch
            || self.content.predecessor_sha384.as_deref()
                != Some(crate::identity::fingerprint(previous).as_str())
            || self.content.predecessor_instance_id.as_ref()
                != Some(&before.content.binding.instance_id)
            || self.content.operation_sha384.as_deref() != Some(operation)
            || self.content.recipient_id != before.content.recipient_id
        {
            return Err("staged admission differs from approved predecessor or operation");
        }
        Ok(())
    }
    pub(crate) fn sign(content: Content, owner: &Identity) -> Result<Self> {
        content
            .binding
            .validate(content.binding.kind, owner.scope(), owner.node_id())?;
        let proof = owner.sign(
            Purpose::TrustTransition,
            content.authority_epoch,
            &Self::frame(&content)?,
        )?;
        let guard = Self { content, proof };
        guard.verify(owner.verifier(), true)?;
        Ok(guard)
    }
    pub(crate) fn verify(&self, trust: &Trust, current: bool) -> Result<()> {
        let c = &self.content;
        c.binding
            .validate(c.binding.kind, trust.scope(), self.proof.node_id)?;
        if c.version != 1
            || !hex(&c.anchor_sha384, 96)
            || !hex(&c.trust_sha384, 96)
            || !hex(&c.recipient_id, 96)
            || c.predecessor_sha384.as_ref().is_some_and(|s| !hex(s, 96))
            || c.operation_sha384.as_ref().is_some_and(|s| !hex(s, 96))
            || c.predecessor_instance_id
                .as_ref()
                .is_some_and(|s| !hex(s, 32) || s == &c.binding.instance_id)
            || self.proof.sequence != c.authority_epoch
        {
            return Err("invalid admission guard");
        }
        match c.phase {
            Phase::Active if c.revision == 0 => {
                if c.authority_epoch != 0
                    || c.predecessor_sha384.is_some()
                    || c.operation_sha384.is_some()
                    || c.predecessor_instance_id.is_some()
                {
                    return Err("active admission genesis contains transition authority");
                }
            }
            Phase::Staged => {
                if c.revision != 0
                    || c.predecessor_sha384.is_none()
                    || c.predecessor_instance_id.is_none()
                    || c.operation_sha384.is_none()
                {
                    return Err("staged admission guard is missing predecessor authority");
                }
            }
            _ => {
                if c.revision == 0 || c.predecessor_sha384.is_none() || c.operation_sha384.is_none()
                {
                    return Err("admission transition is missing authorization");
                }
            }
        }
        let frame = Self::frame(c)?;
        if current {
            trust.verify_current(
                Purpose::TrustTransition,
                c.authority_epoch,
                &frame,
                &self.proof,
            )
        } else {
            trust.verify(
                Purpose::TrustTransition,
                c.authority_epoch,
                &frame,
                &self.proof,
            )
        }
    }
    pub(crate) fn bind(
        &self,
        binding: &Binding,
        anchor: &[u8],
        trust: &Trust,
        recipient: &str,
    ) -> Result<()> {
        if &self.content.binding != binding
            || self.content.anchor_sha384 != crate::identity::fingerprint(anchor)
            || self.content.trust_sha384 != trust.trust_digest()
            || self.content.recipient_id != recipient
        {
            return Err("admission guard does not match component anchor or authority");
        }
        self.verify(trust, true)
    }
    /// Phase check for an independently authenticated ceremony predecessor.
    /// This does not validate completion evidence or authorize runtime startup.
    /// Transformation callers must first verify the complete captured inventory.
    pub(crate) fn require_active_predecessor(&self) -> Result<()> {
        if self.content.phase != Phase::Active {
            return Err("ceremony predecessor admission is not active");
        }
        Ok(())
    }
    pub(crate) fn admit(&self) -> Result<()> {
        if self.content.phase != Phase::Active || self.content.revision != 0 {
            return Err("component admission is not active");
        }
        Ok(())
    }
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| "admission encoding failed")?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err("admission guard exceeds byte bounds");
        }
        Ok(bytes)
    }
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_BYTES {
            return Err("admission guard exceeds byte bounds");
        }
        serde_json::from_slice(bytes).map_err(|_| "invalid admission guard encoding")
    }
}
pub(crate) fn path(database: &Path) -> PathBuf {
    database.with_extension("admission.json")
}
pub(crate) fn intent_path(guard: &Path) -> PathBuf {
    guard.with_extension("pending")
}
pub(crate) fn no_intent(guard: &Path) -> Result<()> {
    match std::fs::symlink_metadata(intent_path(guard)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("interrupted admission transition; explicit recovery required"),
    }
}
pub(crate) fn read(path: &Path) -> Result<Guard> {
    no_intent(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "admission guard missing; explicit recovery required")?;
    let meta = file
        .metadata()
        .map_err(|_| "admission guard metadata unavailable")?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
        || meta.len() > MAX_BYTES
    {
        return Err("invalid admission guard custody");
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "admission guard read failed")?;
    if bytes.len() as u64 != meta.len() {
        return Err("admission guard changed while reading");
    }
    Guard::parse(&bytes)
}
pub(crate) fn create(path: &Path, guard: &Guard) -> Result<()> {
    no_intent(path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "admission guard already exists or is unavailable")?;
    file.write_all(&guard.encode()?)
        .and_then(|_| file.sync_all())
        .map_err(|_| "admission initialization is uncertain; preserve the files")?;
    File::open(path.parent().ok_or("invalid admission path")?)
        .and_then(|f| f.sync_all())
        .map_err(|_| "admission directory sync is uncertain")?;
    Ok(())
}
pub(crate) fn parse_service_anchor(bytes: &[u8], scope: &str, node: u64) -> Result<ServiceAnchor> {
    let anchor: ServiceAnchor = serde_json::from_slice(bytes)
        .map_err(|_| "unsupported store anchor; guarded development state required")?;
    if anchor.version != 2 {
        return Err("unsupported store anchor version");
    }
    anchor.admission.validate(Kind::Service, scope, node)?;
    Ok(anchor)
}
pub(crate) fn service_anchor(bytes: &[u8], owner: &Identity) -> Result<ServiceAnchor> {
    parse_service_anchor(bytes, owner.scope(), owner.node_id())
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeAnchor {
    pub version: u32,
    pub application: Binding,
}
pub(crate) fn node_anchor(binding: &Binding) -> Result<Vec<u8>> {
    serde_json::to_vec(&NodeAnchor {
        version: 1,
        application: binding.clone(),
    })
    .map_err(|_| "Raft admission anchor encoding failed")
}
pub(crate) fn raft_identity(node: u64, manifest: &str, binding: &Binding) -> Result<Vec<u8>> {
    serde_json::to_vec(&(2u32, node, manifest, &binding.instance_id))
        .map_err(|_| "Raft admission identity encoding failed")
}
/// Path-aware admission retains strict genesis-only `Guard::admit` semantics.
pub(crate) fn admit_at(path: &Path, guard: &Guard, trust: &Trust, recipient: &str) -> Result<()> {
    no_intent(path)?;
    if guard.content.phase != Phase::Active {
        return guard.admit();
    }
    if guard.content.revision == 0 {
        guard.admit()?;
        no_return_evidence(path, &guard.content.binding.instance_id)
    } else if crate::integrity::inspection::transformation::preparation::quiescence::abort::preparation::decision::local_return::archive::execution::completion::selected_evidence(path, guard)? {
        crate::integrity::inspection::transformation::preparation::quiescence::abort::preparation::decision::local_return::archive::execution::completion::admit(path, guard, trust, recipient)
    } else if crate::integrity::inspection::transformation::preparation::successor_configuration::activation::delivery::completion::evidence(path)? {
        crate::integrity::inspection::transformation::preparation::successor_configuration::activation::delivery::completion::admit(path, guard, trust, recipient)
    } else {
        crate::integrity::inspection::transformation::preparation::quiescence::abort::preparation::decision::local_return::archive::execution::completion::admit(path, guard, trust, recipient)
    }
}
fn no_return_evidence(path: &Path, instance: &str) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let prefix = {
        let mut bytes = path
            .file_stem()
            .ok_or("invalid admission filename")?
            .as_bytes()
            .to_vec();
        bytes.extend_from_slice(b".abort");
        bytes
    };
    let mut retirement_prefix = path
        .file_stem()
        .ok_or("invalid admission filename")?
        .as_bytes()
        .to_vec();
    retirement_prefix.extend_from_slice(b".retirement");
    let mut return_prefix = path
        .file_stem()
        .ok_or("invalid admission filename")?
        .as_bytes()
        .to_vec();
    return_prefix.extend_from_slice(b".return-");
    let reserved: Vec<_> = [
        "return-plan.json",
        "return-execution.json",
        "return-complete.json",
    ]
    .iter()
    .map(|suffix| path.with_extension(suffix))
    .collect();
    for (count, entry) in std::fs::read_dir(path.parent().ok_or("invalid admission parent")?)
        .map_err(|_| "admission directory inventory unavailable")?
        .enumerate()
    {
        if count >= 4096 {
            return Err("admission directory entry bound exceeded");
        }
        let entry = entry.map_err(|_| "admission directory entry unavailable")?;
        let name = entry.file_name();
        let suffix = format!("-{instance}.archive");
        let retained_archive = name.as_bytes().starts_with(b".keyloom-return-")
            && name.as_bytes().ends_with(suffix.as_bytes());
        if name.as_bytes().starts_with(&prefix)
            || name.as_bytes().starts_with(&retirement_prefix)
            || name.as_bytes().starts_with(&return_prefix)
            || reserved.contains(&entry.path())
            || name.as_bytes().starts_with(b"successor-activation.")
            || name.as_bytes().starts_with(b"successor-selection.")
            || retained_archive
        {
            return Err("genesis guard retains lifecycle evidence; explicit recovery required");
        }
    }
    Ok(())
}
pub(crate) fn admit_service(database: &Path, owner: &Identity) -> Result<Binding> {
    let bytes = crate::integrity::read_file(&database.with_extension("sqlite.lock"), true)?;
    let anchor = service_anchor(&bytes, owner)?;
    let guard = read(&path(database))?;
    guard.bind(
        &anchor.admission,
        &bytes,
        owner.verifier(),
        owner.audit_recipient().id(),
    )?;
    admit_at(
        &path(database),
        &guard,
        owner.verifier(),
        owner.audit_recipient().id(),
    )?;
    Ok(anchor.admission)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn active_genesis_is_bound_to_the_exact_component_and_anchor() {
        let owners = Identity::test_cluster("admission-test", &[1, 2]);
        let binding = Binding::new(Kind::Service, &owners[0]).unwrap();
        let anchor = b"disposable test anchor";
        let guard = Guard::active(binding.clone(), anchor, &owners[0]).unwrap();
        guard
            .bind(
                &binding,
                anchor,
                owners[0].verifier(),
                owners[0].audit_recipient().id(),
            )
            .unwrap();
        guard.admit().unwrap();
        assert!(guard
            .bind(
                &binding,
                b"changed",
                owners[0].verifier(),
                owners[0].audit_recipient().id()
            )
            .is_err());
        let mut wrong = binding.clone();
        wrong.node_id = 2;
        assert!(guard
            .bind(
                &wrong,
                anchor,
                owners[1].verifier(),
                owners[1].audit_recipient().id()
            )
            .is_err());
        let mut wrong_epoch = guard.content.clone();
        wrong_epoch.authority_epoch = 1;
        assert!(Guard::sign(wrong_epoch, &owners[0]).is_err());
        let mut altered = guard;
        altered.content.anchor_sha384 = "a".repeat(96);
        assert!(altered.verify(owners[0].verifier(), true).is_err());
    }
    #[test]
    fn signed_non_active_states_never_grant_runtime_admission() {
        let owner = Identity::test_cluster("admission-phases", &[1]).remove(0);
        let binding = Binding::new(Kind::Service, &owner).unwrap();
        let guard = Guard::active(binding, b"old", &owner).unwrap();
        let previous = guard.encode().unwrap();
        let next_binding = Binding::new(Kind::Service, &owner).unwrap();
        let staged =
            Guard::staged(next_binding, b"new", &owner, 1, &"b".repeat(96), &previous).unwrap();
        staged
            .verify_staged(
                &previous,
                b"new",
                owner.verifier(),
                owner.audit_recipient().id(),
                1,
                &"b".repeat(96),
            )
            .unwrap();
        assert!(staged.admit().is_err());
        assert!(staged.require_active_predecessor().is_err());
        assert!(staged
            .verify_staged(
                &previous,
                b"new",
                owner.verifier(),
                owner.audit_recipient().id(),
                1,
                &"c".repeat(96)
            )
            .is_err());
        for phase in [
            Phase::Quiesced,
            Phase::Retired,
            Phase::Active,
            Phase::SuccessorReady,
        ] {
            let mut content = guard.content.clone();
            content.phase = phase;
            content.revision = 1;
            content.predecessor_sha384 = Some(crate::identity::fingerprint(&previous));
            content.operation_sha384 = Some("b".repeat(96));
            content.authority_epoch = 1;
            let blocked = Guard::sign(content, &owner).unwrap();
            assert!(blocked.admit().is_err());
            assert_eq!(
                blocked.require_active_predecessor().is_ok(),
                phase == Phase::Active
            );
        }
    }
    #[test]
    fn private_guard_io_rejects_missing_pending_aliased_and_occupied_files() {
        let dir = tempfile::tempdir().unwrap();
        let owner = Identity::test_cluster("admission-custody", &[1]).remove(0);
        let guard = Guard::active(
            Binding::new(Kind::Receiver, &owner).unwrap(),
            b"archive",
            &owner,
        )
        .unwrap();
        let path = dir.path().join("archive.admission.json");
        assert!(read(&path).is_err());
        create(&path, &guard).unwrap();
        assert_eq!(read(&path).unwrap(), guard);
        assert!(create(&path, &guard).is_err());
        let saved = std::fs::read(&path).unwrap();
        std::fs::write(intent_path(&path), b"interrupted").unwrap();
        assert!(read(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        std::fs::remove_file(intent_path(&path)).unwrap();
        let alias = dir.path().join("aliased");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(read(&path).is_err());
        std::fs::remove_file(&alias).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read(&path).unwrap(), guard);
    }
}

#[cfg(test)]
mod application_root_tests {
    use super::*;
    #[test]
    fn opened_root_accepts_parent_alias_but_refuses_copy_instance_swap_and_unsafe_links() {
        let directory = tempfile::tempdir().unwrap();
        let identity = Identity::test_cluster("application-file-binding", &[1]).remove(0);
        let admission = Binding::new(Kind::Service, &identity).unwrap();
        let path = directory.path().join("state.sqlite");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(b"opaque generated file identity fixture")
            .unwrap();
        let root = ApplicationRoot::capture(&path, &file, admission.clone()).unwrap();
        let alias = directory.path().join("alias");
        std::os::unix::fs::symlink(directory.path(), &alias).unwrap();
        let alias_path = alias.join("state.sqlite");
        let alias_file = File::open(&alias_path).unwrap();
        let alias_root =
            ApplicationRoot::capture(&alias_path, &alias_file, admission.clone()).unwrap();
        root.require_same(&alias_root).unwrap();
        let copy = directory.path().join("copy.sqlite");
        std::fs::copy(&path, &copy).unwrap();
        let copied =
            ApplicationRoot::capture(&copy, &File::open(&copy).unwrap(), admission).unwrap();
        assert!(root.require_same(&copied).is_err());
        let other_instance = ApplicationRoot::capture(
            &path,
            &file,
            Binding::new(Kind::Service, &identity).unwrap(),
        )
        .unwrap();
        assert!(root.require_same(&other_instance).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(root.require_current().is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let hard = directory.path().join("hard.sqlite");
        std::fs::hard_link(&path, &hard).unwrap();
        assert!(root.require_current().is_err());
        std::fs::remove_file(hard).unwrap();
        root.require_current().unwrap();
        let old = directory.path().join("old.sqlite");
        std::fs::rename(&path, &old).unwrap();
        std::fs::copy(&old, &path).unwrap();
        assert!(root.require_current().is_err());
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&old, &path).unwrap();
        assert!(root.require_current().is_err());
    }
}
