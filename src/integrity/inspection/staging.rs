//! Approved, quarantined capture of a witnessed graph. No transformation,
//! source fencing, active configuration or activation grant is produced.
use super::{
    installation::{Installation, InstallationReport},
    witness::{self, WitnessSet},
    *,
};
use crate::integrity::{
    rollover::{ApprovalRole, Bundle},
    Identity,
};
use rustix::fs::{Mode, OFlags, RenameFlags};
use std::{ffi::CString, io::Write, os::unix::ffi::OsStrExt};
const DOMAIN: &str = "keyloom:quarantine-copy-plan:v2";
const MANIFEST: &str = "manifest.json";
const LIMIT: u64 = 16 * 1024 * 1024;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parent {
    pub path: PathBuf,
    pub device: u64,
    pub inode: u64,
    pub uid: u32,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub source: PathBuf,
    pub name: String,
    pub bytes: u64,
    pub sha384: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicScope {
    pub scope: String,
    pub original_anchor_sha384: String,
    pub recipient_id: String,
    pub current: Bundle,
    pub successor: Option<Bundle>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub version: u32,
    pub root: PathBuf,
    pub parent: Parent,
    pub witnesses: WitnessSet,
    pub scopes: Vec<PublicScope>,
    pub objects: Vec<Object>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub version: u32,
    pub plan_sha384: String,
    pub scope: String,
    pub epoch: u64,
    pub role: ApprovalRole,
    pub observed_at: u64,
    pub proof: Proof,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permit {
    pub version: u32,
    pub plan: Plan,
    pub approvals: Vec<Approval>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    QuarantinedCopyNotTransformed,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u32,
    phase: Phase,
    permit_sha384: String,
    plan_sha384: String,
}
#[derive(Debug, Serialize)]
pub struct Status {
    pub version: u32,
    pub result: &'static str,
    pub phase: Phase,
    pub root: PathBuf,
    pub permit_sha384: String,
    pub plan_sha384: String,
    pub objects: usize,
    pub source_freshness_verified: bool,
    pub source_fenced: bool,
    pub activated: bool,
}
#[derive(Serialize)]
pub struct CapturedInventory {
    pub version: u32,
    pub result: &'static str,
    pub phase: Phase,
    pub permit_sha384: String,
    pub source_freshness_verified: bool,
    pub source_fenced: bool,
    pub activated: bool,
    pub inventory: InstallationReport,
}
pub(super) fn cstr(value: &std::ffi::OsStr) -> Result<CString> {
    CString::new(value.as_bytes()).map_err(|_| "invalid staging path")
}
pub(super) fn canonical_hash(value: &str) -> bool {
    value.len() == 96
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn objects(report: &InstallationReport) -> Vec<Object> {
    report
        .inspection
        .files
        .iter()
        .enumerate()
        .map(|(i, f)| Object {
            source: f.path.clone(),
            name: format!("object-{i:04}.blob"),
            bytes: f.bytes,
            sha384: f.sha384.clone(),
        })
        .collect()
}
fn scopes(report: &InstallationReport, sources: &mut Sources) -> Result<Vec<PublicScope>> {
    report
        .derived_plan
        .scopes
        .iter()
        .map(|s| {
            let current = Bundle::parse(
                &sources.control(
                    &s.bundle_file,
                    crate::integrity::rollover::MAX_BUNDLE_BYTES as u64,
                    true,
                )?,
                &s.original_anchor_sha384,
            )?;
            let successor = s
                .successor_bundle_file
                .as_ref()
                .map(|p| {
                    Bundle::parse(
                        &sources.control(
                            p,
                            crate::integrity::rollover::MAX_BUNDLE_BYTES as u64,
                            true,
                        )?,
                        &s.original_anchor_sha384,
                    )
                })
                .transpose()?;
            Ok(PublicScope {
                scope: current.genesis.scope.clone(),
                original_anchor_sha384: s.original_anchor_sha384.clone(),
                recipient_id: s.recipient_id.clone(),
                current,
                successor,
            })
        })
        .collect()
}
pub(super) fn parent(path: &Path) -> Result<(File, Parent)> {
    let path = path
        .canonicalize()
        .map_err(|_| "staging parent unavailable")?;
    crate::quarantine::reject(&path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|_| "staging parent unavailable")?;
    let meta = file
        .metadata()
        .map_err(|_| "staging parent metadata unavailable")?;
    if !meta.is_dir()
        || meta.permissions().mode() & 0o022 != 0
        || meta.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(
            "staging parent must be owned by the operator without group/world write access",
        );
    }
    Ok((
        file,
        Parent {
            path,
            device: meta.dev(),
            inode: meta.ino(),
            uid: meta.uid(),
        },
    ))
}
pub(super) fn root_name(root: &Path, parent: &Parent) -> Result<CString> {
    if !root.is_absolute()
        || root.parent() != Some(parent.path.as_path())
        || root.components().any(|c| {
            !matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err("staging root must be a new normalized direct child of its pinned parent");
    }
    cstr(root.file_name().ok_or("invalid staging root name")?)
}
pub(super) fn absent_root(root: &Path) -> Result<()> {
    if !matches!(std::fs::symlink_metadata(root),Err(e) if e.kind()==std::io::ErrorKind::NotFound) {
        return Err("staging root already exists or is unavailable; reconcile its recorded permit");
    }
    Ok(())
}
pub(super) fn overlaps(root: &Path, report: &InstallationReport) -> Result<()> {
    let mut directories = Vec::new();
    for artifact in &report.derived_plan.artifacts {
        match artifact {
            Artifact::Service { database, raft, .. } => {
                directories.push(
                    database
                        .parent()
                        .ok_or("invalid source directory")?
                        .to_owned(),
                );
                if let Some(raft) = raft {
                    directories.push(raft.config.directory.clone());
                }
            }
            Artifact::Receiver { database, .. } => directories.push(
                database
                    .parent()
                    .ok_or("invalid source directory")?
                    .to_owned(),
            ),
            Artifact::LocalAudit { descriptor, .. } => {
                directories.push(descriptor.directory.clone())
            }
        }
    }
    for directory in directories {
        let directory = directory
            .canonicalize()
            .map_err(|_| "source directory unavailable")?;
        if root.starts_with(&directory) || directory.starts_with(root) {
            return Err("staging root must be separate from every source component directory");
        }
    }
    Ok(())
}
impl Plan {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    pub fn create(installation: &Installation, witnesses: WitnessSet, root: &Path) -> Result<Self> {
        installation.inspect_with(|report, context, sources| {
            witnesses.verify_locked(&report, context)?;
            let (_, parent) = parent(root.parent().ok_or("invalid staging root")?)?;
            let root = parent
                .path
                .join(root.file_name().ok_or("invalid staging root")?);
            root_name(&root, &parent)?;
            absent_root(&root)?;
            overlaps(&root, &report)?;
            let result = Self {
                version: 2,
                root,
                parent,
                witnesses,
                scopes: scopes(&report, sources)?,
                objects: objects(&report),
            };
            if serde_json::to_vec(&result)
                .map_err(|_| "staging plan encoding failed")?
                .len() as u64
                > LIMIT
            {
                return Err("staging plan exceeds byte bounds");
            }
            Ok(result)
        })
    }
    pub(super) fn context(&self) -> Result<Context> {
        let intent = &self.witnesses.intent;
        intent.validate_at(intent.created_at)?;
        if intent.created_at > crate::identity::now().saturating_add(30)
            || self.version != 2
            || self.scopes.is_empty()
            || self.scopes.len() > 16
            || self.objects.is_empty()
            || self.objects.len() > 512
            || self.scopes.len() != intent.authorities.len()
        {
            return Err("invalid quarantine-copy plan bounds");
        }
        root_name(&self.root, &self.parent)?;
        let mut context = Context {
            original_epoch_inventory: false,
            scopes: BTreeMap::new(),
            expectations: Default::default(),
        };
        for scope in &self.scopes {
            let authority = intent.authority(&scope.scope)?;
            let current = scope.current.verify(&scope.original_anchor_sha384)?;
            let successor = if let Some(next) = &scope.successor {
                if next.transitions.len() != scope.current.transitions.len() + 1
                    || serde_json::to_vec(&next.transitions[..scope.current.transitions.len()])
                        .map_err(|_| "invalid staged trust history")?
                        != serde_json::to_vec(&scope.current.transitions)
                            .map_err(|_| "invalid staged trust history")?
                {
                    return Err("staged successor must extend the exact current trust history");
                }
                next.verify(&scope.original_anchor_sha384)?
            } else {
                current.clone()
            };
            if authority.original_anchor_sha384 != scope.original_anchor_sha384
                || authority.current_epoch != scope.current.transitions.len() as u64
                || authority.current_sha384 != current.trust_digest()
                || authority.successor_sha384 != successor.trust_digest()
                || current.scope() != scope.scope
                || !canonical_hash(&scope.recipient_id)
                || context.scopes.contains_key(&scope.scope)
            {
                return Err("staging authorities differ from the witnessed trust contexts");
            }
            context.scopes.insert(
                scope.scope.clone(),
                ScopeKeys {
                    current,
                    successor,
                    recipient_id: scope.recipient_id.clone(),
                },
            );
        }
        let mut seen = BTreeSet::new();
        let mut total = 0u64;
        for (index, object) in self.objects.iter().enumerate() {
            if object.name != format!("object-{index:04}.blob")
                || !object.source.is_absolute()
                || !seen.insert(&object.source)
                || !canonical_hash(&object.sha384)
                || object.bytes > MAX_FILE_BYTES
            {
                return Err("invalid staging object map");
            }
            total = total
                .checked_add(object.bytes)
                .filter(|v| *v <= MAX_TOTAL_BYTES)
                .ok_or("staging object total exceeds byte bounds")?;
        }
        Ok(context)
    }
    fn current(
        &self,
        report: &InstallationReport,
        context: &Context,
        sources: &mut Sources,
    ) -> Result<File> {
        self.context()?;
        self.witnesses.verify_locked(report, context)?;
        if self.objects != objects(report)
            || witness::digest(&self.scopes)? != witness::digest(&scopes(report, sources)?)?
        {
            return Err("staging plan does not cover the exact inspected graph");
        }
        let (directory, current) = parent(&self.parent.path)?;
        if current != self.parent {
            return Err("staging parent custody changed");
        }
        root_name(&self.root, &self.parent)?;
        absent_root(&self.root)?;
        overlaps(&self.root, report)?;
        Ok(directory)
    }
}
fn frame(
    plan: &Plan,
    scope: &str,
    epoch: u64,
    role: ApprovalRole,
    observed_at: u64,
) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        DOMAIN,
        2,
        Phase::QuarantinedCopyNotTransformed,
        plan.fingerprint()?,
        scope,
        epoch,
        role,
        observed_at,
    ))
    .map_err(|_| "staging approval frame unavailable")
}
impl Approval {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, 32768)
    }
    pub fn issue(
        installation: &Installation,
        plan: &Plan,
        signer: &Identity,
        role: ApprovalRole,
    ) -> Result<Self> {
        installation.inspect_with(|report, context, sources| {
            plan.current(&report, context, sources)?;
            let authority = plan.witnesses.intent.authority(signer.scope())?;
            let keys = context.keys(signer.scope())?;
            let trust = match role {
                ApprovalRole::PreviousApproval => &keys.current,
                ApprovalRole::SuccessorPossession => &keys.successor,
            };
            if signer.verifier().trust_digest() != trust.trust_digest()
                || signer.audit_recipient().id() != keys.recipient_id
            {
                return Err("staging signer differs from the planned authority");
            }
            let observed_at = crate::identity::now();
            let epoch = authority.epoch();
            let proof = signer.sign(
                Purpose::TrustTransition,
                epoch,
                &frame(plan, signer.scope(), epoch, role, observed_at)?,
            )?;
            let result = Self {
                version: 2,
                plan_sha384: plan.fingerprint()?,
                scope: signer.scope().into(),
                epoch,
                role,
                observed_at,
                proof,
            };
            result.verify(plan, context)?;
            Ok(result)
        })
    }
    fn verify(&self, plan: &Plan, context: &Context) -> Result<()> {
        let intent = &plan.witnesses.intent;
        let authority = intent.authority(&self.scope)?;
        if self.version != 2
            || self.plan_sha384 != plan.fingerprint()?
            || self.epoch != authority.epoch()
            || self.observed_at < intent.created_at.saturating_sub(30)
            || self.observed_at >= intent.expires_at
            || self.observed_at > crate::identity::now().saturating_add(30)
        {
            return Err("staging approval does not match the exact plan");
        }
        let keys = context.keys(&self.scope)?;
        let trust = match self.role {
            ApprovalRole::PreviousApproval => &keys.current,
            ApprovalRole::SuccessorPossession => &keys.successor,
        };
        let message = frame(plan, &self.scope, self.epoch, self.role, self.observed_at)?;
        trust.verify_current(Purpose::TrustTransition, self.epoch, &message, &self.proof)?;
        if self.role == ApprovalRole::PreviousApproval {
            keys.successor
                .verify(Purpose::TrustTransition, self.epoch, &message, &self.proof)?;
        }
        Ok(())
    }
}
impl Permit {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    pub fn collect(
        installation: &Installation,
        plan: Plan,
        approvals: Vec<Approval>,
    ) -> Result<Self> {
        let result = Self {
            version: 2,
            plan,
            approvals,
        };
        if serde_json::to_vec(&result)
            .map_err(|_| "staging permit encoding failed")?
            .len() as u64
            > LIMIT
        {
            return Err("staging permit exceeds byte bounds");
        }
        installation.inspect_with(|report, context, sources| {
            result.plan.current(&report, context, sources)?;
            result.authorized(context)?;
            Ok(())
        })?;
        Ok(result)
    }
    pub(super) fn authorized(&self, context: &Context) -> Result<()> {
        if self.version != 2 || self.approvals.is_empty() || self.approvals.len() > 128 {
            return Err("invalid staging approval set");
        }
        let mut seen = BTreeSet::new();
        for approval in &self.approvals {
            approval.verify(&self.plan, context)?;
            let role = match approval.role {
                ApprovalRole::PreviousApproval => 0,
                ApprovalRole::SuccessorPossession => 1,
            };
            if !seen.insert((approval.scope.clone(), role, approval.proof.node_id)) {
                return Err("duplicate staging approval");
            }
        }
        for scope in &self.plan.scopes {
            let keys = context.keys(&scope.scope)?;
            for (role, trust) in [(0, &keys.current), (1, &keys.successor)] {
                for node in trust.node_ids() {
                    if !seen.contains(&(scope.scope.clone(), role, node)) {
                        return Err("staging requires the exact old and successor rosters");
                    }
                }
            }
        }
        Ok(())
    }
    pub fn copy_quarantined(&self, installation: &Installation) -> Result<Status> {
        installation.inspect_with(|report, context, sources| {
            let parent = self.plan.current(&report, context, sources)?;
            self.authorized(context)?;
            let permit_sha384 = self.fingerprint()?;
            let plan_sha384 = self.plan.fingerprint()?;
            let random = crate::crypto::random::<16>()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let name = CString::new(format!(".keyloom-stage-{}-{random}", &plan_sha384[..16]))
                .map_err(|_| "invalid staging directory name")?;
            rustix::fs::mkdirat(&parent, name.as_c_str(), Mode::from_raw_mode(0o700))
                .map_err(|_| "cannot allocate new quarantined staging directory")?;
            let directory = open_at(&parent, &name, true)?;
            let marker = Marker {
                version: 2,
                phase: Phase::QuarantinedCopyNotTransformed,
                permit_sha384: permit_sha384.clone(),
                plan_sha384: plan_sha384.clone(),
            };
            write_new(
                &directory,
                crate::quarantine::MARKER,
                &serde_json::to_vec(&marker).map_err(|_| "quarantine marker encoding failed")?,
            )?;
            let ownership = open_at(
                &directory,
                &CString::new(crate::quarantine::MARKER)
                    .map_err(|_| "invalid quarantine marker")?,
                false,
            )?;
            ownership
                .try_lock_exclusive()
                .map_err(|_| "quarantined graph already being inspected")?;
            // Persist the marker's directory entry and private temporary root
            // before any payload can become durable in that namespace.
            directory
                .sync_all()
                .map_err(|_| "quarantine marker directory durability unknown")?;
            parent
                .sync_all()
                .map_err(|_| "quarantine temporary root durability unknown")?;
            for object in &self.plan.objects {
                let source = sources
                    .files
                    .iter_mut()
                    .find(|f| f.evidence.path == object.source)
                    .ok_or("staging source not captured")?;
                source
                    .file
                    .seek(SeekFrom::Start(0))
                    .map_err(|_| "staging source seek failed")?;
                let mut target = create_at(&directory, &object.name)?;
                let mut digest = Sha384::new();
                let mut remaining = object.bytes;
                let mut buffer = [0u8; 65536];
                while remaining != 0 {
                    let limit = remaining.min(buffer.len() as u64) as usize;
                    let read = source
                        .file
                        .read(&mut buffer[..limit])
                        .map_err(|_| "staging source read failed")?;
                    if read == 0 {
                        return Err("staging source shortened");
                    }
                    target
                        .write_all(&buffer[..read])
                        .map_err(|_| "staging payload write failed")?;
                    digest.update(&buffer[..read]);
                    remaining -= read as u64;
                }
                if source
                    .file
                    .read(&mut buffer[..1])
                    .map_err(|_| "staging source read failed")?
                    != 0
                    || format!("{:x}", digest.finalize()) != object.sha384
                {
                    return Err("staging source changed during copy");
                }
                target
                    .sync_all()
                    .map_err(|_| "staging payload durability unknown")?;
            }
            sources.finish()?;
            write_new(
                &directory,
                MANIFEST,
                &serde_json::to_vec(self).map_err(|_| "staging manifest encoding failed")?,
            )?;
            directory
                .sync_all()
                .map_err(|_| "staging directory durability unknown")?;
            let (_, current) = parent_binding(&self.plan.parent.path)?;
            if current != self.plan.parent {
                return Err("staging parent custody changed before publication");
            }
            publish(
                &parent,
                &name,
                &root_name(&self.plan.root, &self.plan.parent)?,
            )?;
            parent
                .sync_all()
                .map_err(|_| "staging publication durability unknown; inspect recorded permit")?;
            let mut status = check_inner(&self.plan.root, &permit_sha384, Some(&ownership))?;
            status.result = "quarantined_copy_created_not_transformed";
            status.source_freshness_verified = true;
            Ok(status)
        })
    }
}
// Keep helper naming separate from the local parent directory handle.
fn parent_binding(path: &Path) -> Result<(File, Parent)> {
    parent(path)
}
pub(super) fn open_at(parent: &File, name: &CString, directory: bool) -> Result<File> {
    let flags = OFlags::RDONLY
        | OFlags::NOFOLLOW
        | OFlags::CLOEXEC
        | OFlags::NONBLOCK
        | if directory {
            OFlags::DIRECTORY
        } else {
            OFlags::empty()
        };
    rustix::fs::openat(parent, name.as_c_str(), flags, Mode::empty())
        .map(File::from)
        .map_err(|_| "staging entry unavailable")
}
fn create_at(parent: &File, name: &str) -> Result<File> {
    rustix::fs::openat(
        parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map(File::from)
    .map_err(|_| "staging output already exists or is unavailable")
}
pub(super) fn write_new(parent: &File, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = create_at(parent, name)?;
    file.write_all(bytes)
        .map_err(|_| "staging metadata write failed")?;
    file.sync_all()
        .map_err(|_| "staging metadata durability unknown")
}
pub(super) fn publish(parent: &File, from: &CString, to: &CString) -> Result<()> {
    rustix::fs::renameat_with(
        parent,
        from.as_c_str(),
        parent,
        to.as_c_str(),
        RenameFlags::NOREPLACE,
    )
    .map_err(|_| {
        "staging root was not published exclusively; inspect retained quarantined directory"
    })
}
pub(super) fn bounded(parent: &File, name: &str, limit: u64) -> Result<Vec<u8>> {
    let mut file = open_at(
        parent,
        &CString::new(name).map_err(|_| "invalid staging name")?,
        false,
    )?;
    let meta = file
        .metadata()
        .map_err(|_| "staging metadata unavailable")?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.permissions().mode() & 0o077 != 0
        || meta.len() > limit
    {
        return Err("invalid staging file custody or bounds");
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "staging metadata read failed")?;
    let now = file
        .metadata()
        .map_err(|_| "staging metadata unavailable")?;
    let linked = open_at(
        parent,
        &CString::new(name).map_err(|_| "invalid staging name")?,
        false,
    )?
    .metadata()
    .map_err(|_| "staging entry disappeared")?;
    if bytes.len() as u64 != meta.len()
        || !same_file(&meta, &now)
        || meta.uid() != rustix::process::geteuid().as_raw()
        || !linked.is_file()
        || !same_file(&now, &linked)
        || now.nlink() != 1
        || now.permissions().mode() & 0o077 != 0
    {
        return Err("staging metadata changed");
    }
    Ok(bytes)
}
/// Historical integrity check against an independently recorded permit hash.
/// It does not inspect current sources or confer any activation authority.
pub fn check(root: &Path, expected_permit_sha384: &str) -> Result<Status> {
    check_inner(root, expected_permit_sha384, None)
}
fn check_inner(root: &Path, expected_permit_sha384: &str, owned: Option<&File>) -> Result<Status> {
    check_with(root, expected_permit_sha384, owned, |_, _, status| {
        Ok(status)
    })
}
/// Rebuild typed component coverage and verify persisted state using only the
/// approved capture. Logical source paths are never reopened. This is historical
/// evidence, not a fresh inspection, transformation grant or preparation receipt.
pub fn inventory(
    installation: &Installation,
    root: &Path,
    expected_permit_sha384: &str,
) -> Result<CapturedInventory> {
    inspect_with(
        installation,
        root,
        expected_permit_sha384,
        |_, report, _, _| {
            Ok(CapturedInventory {
                version: 2,
                result: "verified_captured_inventory_not_transformed",
                phase: Phase::QuarantinedCopyNotTransformed,
                permit_sha384: expected_permit_sha384.into(),
                source_freshness_verified: false,
                source_fenced: false,
                activated: false,
                inventory: report,
            })
        },
    )
}
pub(super) fn inspect_with<T>(
    installation: &Installation,
    root: &Path,
    expected_permit_sha384: &str,
    finish: impl FnOnce(&Permit, InstallationReport, &Context, &mut Sources) -> Result<T>,
) -> Result<T> {
    check_with(
        root,
        expected_permit_sha384,
        None,
        |permit, directory, status| {
            if witness::digest(installation)? != permit.plan.witnesses.intent.installation_sha384 {
                return Err(
                    "captured inventory requires the exact witnessed installation declaration",
                );
            }
            let mut sources = Sources::new(BTreeSet::new())?;
            let mut pending = BTreeMap::new();
            for object in &permit.plan.objects {
                let file = open_at(directory, &cstr(std::ffi::OsStr::new(&object.name))?, false)?;
                let metadata = file
                    .metadata()
                    .map_err(|_| "captured input metadata unavailable")?;
                if !metadata.is_file()
                    || metadata.nlink() != 1
                    || metadata.permissions().mode() & 0o077 != 0
                    || metadata.uid() != rustix::process::geteuid().as_raw()
                    || metadata.len() != object.bytes
                {
                    return Err("captured input custody changed");
                }
                pending.insert(
                    object.source.clone(),
                    Captured {
                        file,
                        metadata,
                        custody_path: status.root.join(&object.name),
                        evidence: FileEvidence {
                            path: object.source.clone(),
                            bytes: object.bytes,
                            sha384: object.sha384.clone(),
                        },
                        permission_mask: 0o077,
                        cached: None,
                    },
                );
            }
            sources.historical = Some(pending);
            installation.inspect_sources_with(sources, |report, context, sources| {
                if witness::digest(&report)? != permit.plan.witnesses.intent.inspection_sha384 {
                    return Err("captured inventory differs from witnessed inspection");
                }
                finish(permit, report, context, sources)
            })
        },
    )
}
fn check_with<T>(
    root: &Path,
    expected_permit_sha384: &str,
    owned: Option<&File>,
    finish: impl FnOnce(&Permit, &File, Status) -> Result<T>,
) -> Result<T> {
    if !canonical_hash(expected_permit_sha384) {
        return Err("staging check requires the independently recorded permit fingerprint");
    }
    let name = cstr(root.file_name().ok_or("invalid staging root")?)?;
    let (parent, observed_parent) = parent(root.parent().ok_or("invalid staging parent")?)?;
    let directory = open_at(&parent, &name, true)?;
    let root = observed_parent
        .path
        .join(root.file_name().ok_or("invalid staging root")?);
    let meta = directory
        .metadata()
        .map_err(|_| "staging directory metadata unavailable")?;
    if !meta.is_dir()
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != rustix::process::geteuid().as_raw()
    {
        return Err("staging directory must remain private and operator-owned");
    }
    let ownership = open_at(
        &directory,
        &CString::new(crate::quarantine::MARKER).map_err(|_| "invalid quarantine marker")?,
        false,
    )?;
    if let Some(owned) = owned {
        if !same_file(
            &owned
                .metadata()
                .map_err(|_| "staging ownership unavailable")?,
            &ownership
                .metadata()
                .map_err(|_| "staging ownership unavailable")?,
        ) {
            return Err("staging ownership changed");
        }
    } else {
        ownership
            .try_lock_exclusive()
            .map_err(|_| "quarantined graph is busy")?;
    }
    let marker_bytes = bounded(&directory, crate::quarantine::MARKER, 32768)?;
    let manifest_bytes = bounded(&directory, MANIFEST, LIMIT)?;
    let marker: Marker =
        serde_json::from_slice(&marker_bytes).map_err(|_| "invalid staging quarantine marker")?;
    let permit: Permit =
        serde_json::from_slice(&manifest_bytes).map_err(|_| "invalid staging manifest")?;
    if marker.version != 2 || marker.phase != Phase::QuarantinedCopyNotTransformed {
        return Err("invalid staging quarantine marker phase");
    }
    if marker.permit_sha384 != expected_permit_sha384 {
        return Err("staging marker differs from recorded permit");
    }
    if permit.fingerprint()? != expected_permit_sha384 {
        return Err("stored staging permit fingerprint mismatch");
    }
    if marker.plan_sha384 != permit.plan.fingerprint()? {
        return Err("stored staging plan fingerprint mismatch");
    }
    if permit.plan.root != root {
        return Err("staging root path differs from approved plan");
    }
    if permit.plan.parent != observed_parent {
        return Err("staging parent differs from approved binding");
    }
    let context = permit.plan.context()?;
    permit.authorized(&context)?;
    let mut expected = BTreeSet::from([MANIFEST.to_owned(), crate::quarantine::MARKER.to_owned()]);
    for object in &permit.plan.objects {
        let bytes = bounded(&directory, &object.name, object.bytes)?;
        if bytes.len() as u64 != object.bytes
            || crate::identity::fingerprint(&bytes) != object.sha384
        {
            return Err("staged payload differs from approved source bytes");
        }
        expected.insert(object.name.clone());
    }
    let observed = std::fs::read_dir(&root)
        .map_err(|_| "staging directory listing unavailable")?
        .take(expected.len() + 1)
        .map(|entry| {
            entry
                .map_err(|_| "staging entry unavailable")
                .and_then(|e| {
                    e.file_name()
                        .into_string()
                        .map_err(|_| "invalid staging entry name")
                })
        })
        .collect::<Result<BTreeSet<_>>>()?;
    if observed != expected {
        return Err("staging directory contains missing or unexpected entries");
    }
    let result = finish(
        &permit,
        &directory,
        Status {
            version: 2,
            result: "verified_quarantined_copy_not_transformed",
            phase: Phase::QuarantinedCopyNotTransformed,
            root: root.clone(),
            permit_sha384: expected_permit_sha384.into(),
            plan_sha384: marker.plan_sha384,
            objects: permit.plan.objects.len(),
            source_freshness_verified: false,
            source_fenced: false,
            activated: false,
        },
    )?;
    if bounded(&directory, crate::quarantine::MARKER, 32768)? != marker_bytes
        || bounded(&directory, MANIFEST, LIMIT)? != manifest_bytes
        || parent_binding(&observed_parent.path)?.1 != observed_parent
        || !same_file(
            &ownership
                .metadata()
                .map_err(|_| "staging ownership unavailable")?,
            &open_at(
                &directory,
                &cstr(std::ffi::OsStr::new(crate::quarantine::MARKER))?,
                false,
            )?
            .metadata()
            .map_err(|_| "staging ownership unavailable")?,
        )
    {
        return Err("staging manifest or ownership changed during check");
    }
    let current = std::fs::symlink_metadata(&root).map_err(|_| "staging path disappeared")?;
    if !same_file(&meta, &current)
        || !current.is_dir()
        || current.permissions().mode() & 0o077 != 0
        || current.uid() != meta.uid()
    {
        return Err("staging root custody changed during check");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publication_never_replaces_even_an_existing_empty_directory() {
        let root = tempfile::tempdir().unwrap();
        let directory = File::open(root.path()).unwrap();
        std::fs::create_dir(root.path().join("from")).unwrap();
        std::fs::write(root.path().join("from/payload"), b"preserve").unwrap();
        std::fs::create_dir(root.path().join("to")).unwrap();
        let before = std::fs::metadata(root.path().join("to")).unwrap();
        let from = CString::new("from").unwrap();
        let to = CString::new("to").unwrap();
        assert!(publish(&directory, &from, &to).is_err());
        assert_eq!(
            std::fs::metadata(root.path().join("to")).unwrap().ino(),
            before.ino()
        );
        assert_eq!(
            std::fs::read(root.path().join("from/payload")).unwrap(),
            b"preserve"
        );
        std::fs::remove_dir(root.path().join("to")).unwrap();
        publish(&directory, &from, &to).unwrap();
        assert!(!root.path().join("from").exists());
        assert_eq!(
            std::fs::read(root.path().join("to/payload")).unwrap(),
            b"preserve"
        );
    }
}
