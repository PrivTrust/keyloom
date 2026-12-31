//! Durable component-local selection. A ready guard remains non-admitting.
//! No complete activation decision or runtime successor admission is issued here.
use super::*;
use crate::admission::{Guard, Phase as AdmissionPhase};
use authorization::Permit;

const VERSION: u32 = 1;
const DOMAIN: &str = "keyloom:successor-local-readiness:v1";
const RECORD_LIMIT: u64 = 262144;
const INTENT: &str = "successor-selection.intent.json";
const PIN: &str = "successor-selection.pin.json";
const RECEIPT: &str = "successor-selection.ready.json";
const TEMP: &str = "successor-selection.guard.tmp";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionContent {
    pub version: u32,
    pub permit_sha384: String,
    pub prepared_sha384: String,
    pub retirement_sha384: String,
    pub component: Component,
    pub directory: staging::Parent,
    pub configuration_file: PathBuf,
    pub configuration_sha384: String,
    pub staged_guard: Guard,
    pub epoch: u64,
    pub nonce: String,
    pub selected_at: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub content: SelectionContent,
    pub proof: Proof,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub version: u32,
    pub selection_sha384: String,
    pub guard_sha384: String,
    pub proof: Proof,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub version: u32,
    pub selection: Selection,
    pub guard: Guard,
    pub pin: Pin,
    pub ready_at: u64,
    pub proof: Proof,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    version: u32,
    selection: Selection,
    guard: Guard,
    pin: Pin,
}
#[derive(Serialize)]
pub struct PublicVerification {
    pub result: &'static str,
    pub ready_sha384: String,
    pub component: Component,
    pub local_readiness_attested: bool,
    pub current_custody_verified: bool,
    pub private_files_opened: bool,
    pub activated: bool,
}
fn bytes(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| "successor readiness encoding failed")?;
    if bytes.len() as u64 > RECORD_LIMIT {
        return Err("successor readiness record exceeds bounds");
    }
    Ok(bytes)
}
fn selected<'a>(permit: &'a Permit, component: &Component) -> Result<&'a PreparedComponent> {
    permit
        .draft
        .prepared()
        .draft
        .evidence
        .components
        .iter()
        .find(|c| &c.component == component)
        .ok_or("successor readiness component is not prepared")
}
pub(super) fn guard_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Service => "store.admission.json",
        Kind::LocalAudit => "denials.admission.json",
        Kind::Receiver => "archive.admission.json",
    }
}
fn verify_signature(
    trust: &Trust,
    content: &SelectionContent,
    frame: &[u8],
    proof: &Proof,
) -> Result<()> {
    if proof.node_id != content.component.node_id {
        return Err("successor readiness signer differs from assigned component");
    }
    trust.verify_current(Purpose::TrustTransition, content.epoch, frame, proof)
}
impl Selection {
    fn frame(&self) -> Result<Vec<u8>> {
        bytes(&(DOMAIN, "selection", &self.content))
    }
    fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
}
impl Pin {
    fn frame(&self) -> Result<Vec<u8>> {
        bytes(&(
            DOMAIN,
            "pin",
            self.version,
            &self.selection_sha384,
            &self.guard_sha384,
        ))
    }
}
impl Ready {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, RECORD_LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    /// Declared local receipt location; callers must authenticate the record first.
    pub fn receipt_path(&self) -> PathBuf {
        self.selection.content.directory.path.join(RECEIPT)
    }
    fn frame(&self) -> Result<Vec<u8>> {
        bytes(&(
            DOMAIN,
            "ready",
            self.version,
            self.selection.fingerprint()?,
            witness::digest(&self.guard)?,
            witness::digest(&self.pin)?,
            self.ready_at,
        ))
    }
    fn intent(&self) -> Intent {
        Intent {
            version: self.version,
            selection: self.selection.clone(),
            guard: self.guard.clone(),
            pin: self.pin.clone(),
        }
    }
    pub(super) fn verify(
        &self,
        permit: &Permit,
        expected: &str,
        trust: &Trust,
        component: &Component,
    ) -> Result<()> {
        bytes(self)?;
        self.intent().verify(permit, expected, trust, component)?;
        if self.ready_at < self.selection.content.selected_at
            || self.ready_at > crate::identity::now().saturating_add(30)
        {
            return Err("successor readiness receipt chronology invalid");
        }
        verify_signature(trust, &self.selection.content, &self.frame()?, &self.proof)
    }
    pub fn check_public(
        &self,
        permit: &Permit,
        expected: &str,
        trust: &Trust,
        component: &Component,
        recipient: &str,
    ) -> Result<PublicVerification> {
        permit.check_public(expected, trust, component, recipient)?;
        self.verify(permit, expected, trust, component)?;
        Ok(PublicVerification {
            result: "signed_local_successor_readiness_verified_not_activated",
            ready_sha384: self.fingerprint()?,
            component: component.clone(),
            local_readiness_attested: true,
            current_custody_verified: false,
            private_files_opened: false,
            activated: false,
        })
    }
}

impl Intent {
    fn verify(
        &self,
        permit: &Permit,
        expected: &str,
        trust: &Trust,
        component: &Component,
    ) -> Result<()> {
        bytes(self)?;
        let c = &self.selection.content;
        let prepared = selected(permit, component)?;
        let pins = match component.kind {
            Kind::Service | Kind::LocalAudit => &permit.draft.proposed.services,
            Kind::Receiver => &permit.draft.proposed.receivers,
        };
        let authority = permit
            .draft
            .prepared()
            .draft
            .evidence
            .authorities
            .iter()
            .find(|a| a.scope == component.scope)
            .ok_or("successor readiness authority missing")?;
        if self.version != VERSION
            || c.version != VERSION
            || c.permit_sha384 != expected
            || c.prepared_sha384 != permit.draft.prepared().fingerprint()?
            || c.retirement_sha384 != permit.draft.retirement.fingerprint()?
            || &c.component != component
            || c.directory != prepared.directory
            || c.epoch != authority.epoch
            || c.selected_at < permit.draft.created_at
            || c.selected_at > crate::identity::now().saturating_add(30)
            || c.nonce.len() != 32
            || !c
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !pins
                .iter()
                .any(|p| p.file == c.configuration_file && p.sha384 == c.configuration_sha384)
            || c.staged_guard.content.binding != prepared.admission
            || c.staged_guard.content.phase != AdmissionPhase::Staged
            || c.staged_guard.content.authority_epoch != c.epoch
            || c.staged_guard.content.trust_sha384 != trust.trust_digest()
            || c.staged_guard.content.recipient_id != authority.recipient_id
            || c.staged_guard.content.operation_sha384.as_deref()
                != Some(&permit.draft.prepared().draft.permit.fingerprint()?)
        {
            return Err("successor readiness selection differs from approved operation");
        }
        c.staged_guard.verify(trust, true)?;
        verify_signature(trust, c, &self.selection.frame()?, &self.selection.proof)?;
        let mut content = c.staged_guard.content.clone();
        content.phase = AdmissionPhase::SuccessorReady;
        content.revision = content
            .revision
            .checked_add(1)
            .ok_or("successor readiness revision overflow")?;
        content.predecessor_sha384 = Some(witness::digest(&c.staged_guard)?);
        content.operation_sha384 = Some(self.selection.fingerprint()?);
        if self.guard.content != content
            || self.pin.version != VERSION
            || self.pin.selection_sha384 != self.selection.fingerprint()?
            || self.pin.guard_sha384 != witness::digest(&self.guard)?
        {
            return Err("successor readiness guard or pin differs from selection");
        }
        self.guard.verify(trust, true)?;
        verify_signature(trust, c, &self.pin.frame()?, &self.pin.proof)
    }
}

// This narrowly scoped opener is used only after independent permit checking.
// Generic staging::parent deliberately refuses roots containing quarantine markers.
pub(super) fn prepared_directory(path: &Path) -> Result<(File, staging::Parent)> {
    if !successor_layout::absolute_clean(path)
        || path
            .canonicalize()
            .map_err(|_| "prepared readiness root unavailable")?
            != path
    {
        return Err("prepared readiness root is relocated or aliased");
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "prepared readiness root unavailable")?;
    let metadata = file
        .metadata()
        .map_err(|_| "prepared readiness root metadata unavailable")?;
    if !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err("prepared readiness root custody invalid");
    }
    Ok((
        file,
        staging::Parent {
            path: path.into(),
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
        },
    ))
}
struct Local {
    directory: File,
    binding: staging::Parent,
    parent: staging::Parent,
    sources: Sources,
    manifest: Manifest,
    guard: Guard,
    retained: Option<Intent>,
    completed: Option<Ready>,
    delivery_preparation: Option<Vec<u8>>,
}
impl Local {
    fn open(permit: &Permit, component: &Component, expected: &str, trust: &Trust) -> Result<Self> {
        Self::open_inner(permit, component, expected, trust, None)
    }
    fn open_inner(
        permit: &Permit,
        component: &Component,
        expected: &str,
        trust: &Trust,
        delivery_preparation: Option<Vec<u8>>,
    ) -> Result<Self> {
        let prepared = selected(permit, component)?;
        let root = &prepared.directory.path;
        let (directory, binding) = prepared_directory(root)?;
        let output = permit
            .draft
            .prepared()
            .draft
            .permit
            .plan
            .output(component)?;
        let parent = staging::parent(root.parent().ok_or("invalid prepared readiness root")?)?.1;
        if parent != output.parent {
            return Err("prepared readiness root parent custody changed");
        }
        if binding != prepared.directory {
            return Err("successor readiness directory identity changed");
        }
        let mut sources =
            Sources::prepared_outputs(BTreeSet::from([root.join(crate::quarantine::MARKER)]))?;
        let mut locks = BTreeSet::from([root.join(match component.kind {
            Kind::Service => "store.sqlite.lock",
            Kind::LocalAudit => "denials.lock",
            Kind::Receiver => "archive.audit.lock",
        })]);
        // Manifest bytes are authenticated before they can determine extra locks.
        let manifest_bytes = sources.read(&root.join(MANIFEST), LIMIT)?;
        let marker_bytes = sources.read(&root.join(crate::quarantine::MARKER), 32768)?;
        if crate::identity::fingerprint(&manifest_bytes) != prepared.manifest_sha384
            || crate::identity::fingerprint(&marker_bytes) != prepared.marker_sha384
        {
            return Err("successor readiness manifest or marker differs from preparation");
        }
        let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|_| "invalid successor readiness manifest")?;
        let marker: Marker = serde_json::from_slice(&marker_bytes)
            .map_err(|_| "invalid successor readiness marker")?;
        let transform = &permit.draft.prepared().draft.permit;
        let transform_sha = transform.fingerprint()?;
        if manifest.version != FORMAT
            || marker.version != FORMAT
            || marker.phase != Phase::TransformedComponentNotActivated
            || marker.permit_sha384 != transform_sha
            || manifest.permit.fingerprint()? != transform_sha
            || manifest.receipt.component != *component
            || witness::digest(&manifest.receipt)? != prepared.receipt_sha384
            || marker.receipt_sha384 != prepared.receipt_sha384
        {
            return Err("successor readiness receipt differs from preparation");
        }
        manifest
            .receipt
            .verify(transform, &permit.draft.context()?)?;
        if matches!(&manifest.receipt.preservation, Preservation::Service(s) if s.raft.is_some()) {
            locks.insert(root.join("node.lock"));
        }
        sources.lock(locks)?;
        let retained = Self::optional(&directory, INTENT)?
            .map(|b| {
                serde_json::from_slice::<Intent>(&b)
                    .map_err(|_| "invalid successor readiness intent")
            })
            .transpose()?;
        if let Some(intent) = &retained {
            intent.verify(permit, expected, trust, component)?;
        }
        let completed = Self::optional(&directory, RECEIPT)?
            .map(|b| {
                serde_json::from_slice::<Ready>(&b)
                    .map_err(|_| "invalid successor readiness receipt")
            })
            .transpose()?;
        if let Some(ready) = &completed {
            ready.verify(permit, expected, trust, component)?;
            if retained.as_ref().map(bytes).transpose()? != Some(bytes(&ready.intent())?) {
                return Err("successor readiness receipt differs from retained intent");
            }
        }
        let guard_bytes = staging::bounded(
            &directory,
            guard_name(component.kind),
            crate::admission::MAX_BYTES,
        )?;
        let guard = Guard::parse(&guard_bytes)?;
        for payload in &manifest.receipt.payloads {
            if payload.name == guard_name(component.kind) {
                let before = if let Some(ready) = &retained {
                    ready.selection.content.staged_guard.encode()?
                } else {
                    guard_bytes.clone()
                };
                if before.len() as u64 != payload.bytes
                    || crate::identity::fingerprint(&before) != payload.sha384
                {
                    return Err("successor readiness staged guard differs from prepared payload");
                }
                if let Some(ready) = &retained {
                    if guard_bytes != before && guard_bytes != ready.guard.encode()? {
                        return Err("successor readiness guard conflicts with retained selection");
                    }
                } else if guard.content.phase != AdmissionPhase::Staged
                    || guard.content.binding != prepared.admission
                {
                    return Err("successor readiness requires exact initial staged guard");
                }
            } else {
                let value = sources.read(&root.join(&payload.name), payload.bytes)?;
                if value.len() as u64 != payload.bytes
                    || crate::identity::fingerprint(&value) != payload.sha384
                {
                    return Err("successor readiness payload differs from preparation");
                }
            }
        }
        let mut local = Self {
            directory,
            binding,
            parent,
            sources,
            manifest,
            guard,
            retained,
            completed,
            delivery_preparation,
        };
        local.check()?;
        Ok(local)
    }
    fn optional(directory: &File, name: &str) -> Result<Option<Vec<u8>>> {
        match rustix::fs::statat(directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(_) => Err("successor readiness sidecar metadata unavailable"),
            Ok(_) => staging::bounded(directory, name, RECORD_LIMIT).map(Some),
        }
    }
    fn check(&mut self) -> Result<()> {
        let held = self
            .directory
            .metadata()
            .map_err(|_| "successor readiness directory unavailable")?;
        if held.dev() != self.binding.device
            || held.ino() != self.binding.inode
            || held.uid() != self.binding.uid
            || held.permissions().mode() & 0o077 != 0
            || prepared_directory(&self.binding.path)?.1 != self.binding
            || staging::parent(&self.parent.path)?.1 != self.parent
        {
            return Err("successor readiness directory custody changed");
        }
        let mut names = BTreeSet::from([MANIFEST.to_owned(), crate::quarantine::MARKER.to_owned()]);
        names.extend(
            self.manifest
                .receipt
                .payloads
                .iter()
                .map(|p| p.name.clone()),
        );
        let current = staging::bounded(
            &self.directory,
            guard_name(self.manifest.receipt.component.kind),
            crate::admission::MAX_BYTES,
        )?;
        if let Some(ready) = &self.retained {
            if Self::optional(&self.directory, INTENT)? != Some(bytes(ready)?) {
                return Err("successor readiness intent changed");
            }
            names.insert(INTENT.into());
            for (name, wanted) in [(PIN, bytes(&ready.pin)?), (TEMP, ready.guard.encode()?)] {
                if let Some(found) = Self::optional(&self.directory, name)? {
                    if found != wanted {
                        return Err("successor readiness retained sidecar conflicts");
                    }
                    names.insert(name.into());
                }
            }
            if current != ready.selection.content.staged_guard.encode()?
                && current != ready.guard.encode()?
            {
                return Err("successor readiness guard changed");
            }
            if let Some(completed) = &self.completed {
                if Self::optional(&self.directory, RECEIPT)? != Some(bytes(completed)?)
                    || bytes(&completed.intent())? != bytes(ready)?
                    || current != ready.guard.encode()?
                    || Self::optional(&self.directory, PIN)?.is_none()
                {
                    return Err("successor readiness completion lacks selected guard or pin");
                }
                names.insert(RECEIPT.into());
            }
            if Self::optional(&self.directory, PIN)?.is_some() && current != ready.guard.encode()? {
                return Err("successor readiness pin conflicts with staged guard");
            }
        } else if current != self.guard.encode()? {
            return Err("successor readiness initial guard changed");
        }
        if let Some(expected) = &self.delivery_preparation {
            if let Some(found) = optional_delivery_record(&self.directory)? {
                if &found != expected {
                    return Err("delivery preparation conflicts with authorized local proposal");
                }
                names.insert(activation::delivery::INTENT_FILE.into());
            }
        }
        let entries = std::fs::read_dir(&self.binding.path)
            .map_err(|_| "successor readiness directory listing unavailable")?
            .take(names.len() + 1)
            .map(|e| {
                e.map_err(|_| "successor readiness directory entry unavailable")?
                    .file_name()
                    .into_string()
                    .map_err(|_| "invalid successor readiness entry name")
            })
            .collect::<Result<BTreeSet<_>>>()?;
        if entries != names {
            return Err("successor readiness root contains undeclared files");
        }
        self.sources.finish()?;
        for file in self
            .sources
            .files
            .iter()
            .map(|f| &f.file)
            .chain(self.sources.locks.iter().map(|l| &l.file))
        {
            if file
                .metadata()
                .map_err(|_| "successor readiness input ownership unavailable")?
                .uid()
                != rustix::process::geteuid().as_raw()
            {
                return Err("successor readiness input owner changed");
            }
        }
        Ok(())
    }
    fn sync(&mut self) -> Result<()> {
        self.directory
            .sync_all()
            .map_err(|_| "successor readiness directory durability uncertain")?;
        self.check()
    }
    fn write(&mut self, name: &str, value: &[u8]) -> Result<()> {
        self.check()?;
        match Self::optional(&self.directory, name)? {
            Some(found) if found == value => {
                staging::open_at(
                    &self.directory,
                    &staging::cstr(std::ffi::OsStr::new(name))?,
                    false,
                )?
                .sync_all()
                .map_err(|_| "successor readiness retained file durability uncertain")?;
            }
            Some(_) => return Err("successor readiness publication conflicts with retained bytes"),
            None => {
                staging::write_new(&self.directory, name, value)?;
            }
        }
        self.directory
            .sync_all()
            .map_err(|_| "successor readiness publication durability uncertain")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum InterruptionPoint {
    Intent,
    GuardTemporary,
    Guard,
    Pin,
    Receipt,
}
fn interrupt(at: InterruptionPoint, requested: Option<InterruptionPoint>) -> Result<()> {
    if requested == Some(at) {
        Err("injected successor readiness interruption; preserve evidence")
    } else {
        Ok(())
    }
}
pub(super) struct EndpointCustody {
    entries: Vec<(PathBuf, File, staging::Parent)>,
}
impl EndpointCustody {
    pub(super) fn open(
        permit: &Permit,
        component: &Component,
        configuration: &Path,
        public: &mut Sources,
    ) -> Result<Self> {
        let mut entries = Vec::new();
        if component.kind != Kind::Receiver {
            let config: crate::configuration::Service =
                serde_json::from_slice(&public.captured_bytes(configuration, 262144)?)
                    .map_err(|_| "invalid successor endpoint configuration")?;
            if config.socket == config.operator_socket {
                return Err("successor customer and operator sockets must differ");
            }
            for socket in [config.socket, config.operator_socket] {
                if !successor_layout::absolute_clean(&socket) {
                    return Err("successor endpoint requires a clean absolute path");
                }
                let parent = socket.parent().ok_or("invalid successor socket parent")?;
                let (directory, binding) = staging::parent(parent)?;
                let resolved = binding
                    .path
                    .join(socket.file_name().ok_or("invalid successor socket name")?);
                let prepared = permit.draft.prepared();
                let roots = permit
                    .draft
                    .retirement
                    .permit
                    .draft
                    .directories
                    .iter()
                    .map(|d| &d.path)
                    .chain(
                        prepared
                            .draft
                            .evidence
                            .components
                            .iter()
                            .map(|c| &c.directory.path),
                    )
                    .chain(std::iter::once(
                        &prepared.draft.permit.plan.capture.plan.root,
                    ));
                if roots
                    .into_iter()
                    .any(|root| socket.starts_with(root) || resolved.starts_with(root))
                    || permit
                        .draft
                        .snapshot
                        .files
                        .iter()
                        .any(|f| f.path == socket || f.path == resolved)
                    || permit
                        .draft
                        .snapshot
                        .private_references_not_read
                        .iter()
                        .any(|r| r.path == socket || r.path == resolved)
                {
                    return Err(
                        "successor endpoint overlaps protected data or configuration inputs",
                    );
                }
                let socket = resolved;
                std::os::unix::net::SocketAddr::from_pathname(&socket)
                    .map_err(|_| "successor endpoint is not a supported local socket path")?;
                if entries.iter().any(|(other, _, _)| other == &socket) {
                    return Err("successor customer and operator endpoints alias each other");
                }
                entries.push((socket, directory, binding));
            }
        }
        let endpoints = Self { entries };
        endpoints.check()?;
        Ok(endpoints)
    }
    pub(super) fn check(&self) -> Result<()> {
        for (socket, directory, binding) in &self.entries {
            let held = directory
                .metadata()
                .map_err(|_| "successor endpoint parent unavailable")?;
            if held.dev() != binding.device
                || held.ino() != binding.inode
                || held.uid() != binding.uid
                || held.permissions().mode() & 0o022 != 0
                || held.permissions().mode() & 0o300 != 0o300
                || staging::parent(&binding.path)?.1 != *binding
            {
                return Err("successor endpoint parent custody changed");
            }
            if !matches!(std::fs::symlink_metadata(socket), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                return Err("successor endpoint is occupied; preserve existing entry");
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct LocalStatus {
    pub result: &'static str,
    pub component: Component,
    pub selection_retained: bool,
    pub selected_guard_present: bool,
    pub pin_present: bool,
    pub ready: bool,
    pub private_credentials_verified: bool,
    pub current_custody_verified: bool,
    pub activated: bool,
}
impl Permit {
    /// Read-only, local reconciliation inspection; no remote data is accessed.
    pub fn local_successor_status(
        &self,
        expected: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration_file: &Path,
    ) -> Result<LocalStatus> {
        if let Some((_, installed)) = activation::delivery::completion::completed_readiness(
            self,
            expected,
            pinned,
            component,
            recipient,
            configuration_file,
        )? {
            return Ok(LocalStatus {
                result: "completed_successor_readiness_reconciled",
                component: component.clone(),
                selection_retained: true,
                selected_guard_present: false,
                pin_present: true,
                ready: true,
                private_credentials_verified: false,
                current_custody_verified: false,
                activated: installed,
            });
        }
        self.with_local_credentials(
            expected,
            pinned,
            component,
            recipient,
            configuration_file,
            |_, _, public| {
                let endpoints = EndpointCustody::open(self, component, configuration_file, public)?;
                let mut local = Local::open(self, component, expected, pinned)?;
                if local
                    .retained
                    .as_ref()
                    .is_some_and(|r| r.selection.content.configuration_file != configuration_file)
                {
                    return Err("successor readiness already selected another configuration");
                }
                let selection_retained = local.retained.is_some();
                let selected_guard_present =
                    local.guard.content.phase == AdmissionPhase::SuccessorReady;
                let pin_present = Local::optional(&local.directory, PIN)?.is_some();
                let ready = Local::optional(&local.directory, RECEIPT)?.is_some();
                local.check()?;
                endpoints.check()?;
                Ok(LocalStatus {
                    result: "local_successor_readiness_inspected_not_activated",
                    component: component.clone(),
                    selection_retained,
                    selected_guard_present,
                    pin_present,
                    ready,
                    private_credentials_verified: true,
                    current_custody_verified: true,
                    activated: false,
                })
            },
        )
    }
    /// Establish exactly this prepared root's readiness; every guard remains non-admitting.
    pub fn prepare_local_successor(
        &self,
        expected: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration_file: &Path,
    ) -> Result<Ready> {
        self.prepare_local_successor_inner(
            expected,
            pinned,
            component,
            recipient,
            configuration_file,
            None,
        )
    }
    #[cfg(feature = "test-faults")]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_local_successor_with_interruption(
        &self,
        expected: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration_file: &Path,
        point: InterruptionPoint,
    ) -> Result<Ready> {
        self.prepare_local_successor_inner(
            expected,
            pinned,
            component,
            recipient,
            configuration_file,
            Some(point),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn prepare_local_successor_inner(
        &self,
        expected: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration_file: &Path,
        failure: Option<InterruptionPoint>,
    ) -> Result<Ready> {
        if let Some((ready, _)) = activation::delivery::completion::completed_readiness(
            self,
            expected,
            pinned,
            component,
            recipient,
            configuration_file,
        )? {
            return Ok(ready);
        }
        self.with_local_credentials(
            expected,
            pinned,
            component,
            recipient,
            configuration_file,
            |owner, observation, public| {
                let endpoints = EndpointCustody::open(self, component, configuration_file, public)?;
                let mut local = Local::open(self, component, expected, pinned)?;
                let prepared = selected(self, component)?;
                let ready = if let Some(ready) = &local.retained {
                    if ready.selection.content.configuration_file != configuration_file {
                        return Err("successor readiness already selected another configuration");
                    }
                    ready.clone()
                } else {
                    local.guard.verify(pinned, true)?;
                    let mut selection = Selection {
                        content: SelectionContent {
                            version: VERSION,
                            permit_sha384: expected.into(),
                            prepared_sha384: self.draft.prepared().fingerprint()?,
                            retirement_sha384: self.draft.retirement.fingerprint()?,
                            component: component.clone(),
                            directory: prepared.directory.clone(),
                            configuration_file: configuration_file.into(),
                            configuration_sha384: observation.content.configuration_sha384.clone(),
                            staged_guard: local.guard.clone(),
                            epoch: local.guard.content.authority_epoch,
                            nonce: observation.content.nonce.clone(),
                            selected_at: crate::identity::now(),
                        },
                        proof: local.guard.proof.clone(),
                    };
                    selection.proof = owner.sign(
                        Purpose::TrustTransition,
                        selection.content.epoch,
                        &selection.frame()?,
                    )?;
                    let mut content = local.guard.content.clone();
                    content.phase = AdmissionPhase::SuccessorReady;
                    content.revision = content
                        .revision
                        .checked_add(1)
                        .ok_or("successor readiness revision overflow")?;
                    content.predecessor_sha384 = Some(witness::digest(&local.guard)?);
                    content.operation_sha384 = Some(selection.fingerprint()?);
                    let guard = Guard::sign(content, owner)?;
                    let mut pin = Pin {
                        version: VERSION,
                        selection_sha384: selection.fingerprint()?,
                        guard_sha384: witness::digest(&guard)?,
                        proof: guard.proof.clone(),
                    };
                    pin.proof = owner.sign(
                        Purpose::TrustTransition,
                        selection.content.epoch,
                        &pin.frame()?,
                    )?;
                    let ready = Intent {
                        version: VERSION,
                        selection,
                        guard,
                        pin,
                    };
                    ready.verify(self, expected, pinned, component)?;
                    local.check()?;
                    public.finish()?;
                    endpoints.check()?;
                    local.write(INTENT, &bytes(&ready)?)?;
                    local.retained = Some(ready.clone());
                    ready
                };
                local.sync()?;
                interrupt(InterruptionPoint::Intent, failure)?;
                let current = staging::bounded(
                    &local.directory,
                    guard_name(component.kind),
                    crate::admission::MAX_BYTES,
                )?;
                if current != ready.guard.encode()? {
                    local.check()?;
                    local.write(TEMP, &ready.guard.encode()?)?;
                    interrupt(InterruptionPoint::GuardTemporary, failure)?;
                    local.check()?;
                    rustix::fs::renameat(
                        &local.directory,
                        TEMP,
                        &local.directory,
                        guard_name(component.kind),
                    )
                    .map_err(|_| {
                        "successor readiness guard publication uncertain; preserve evidence"
                    })?;
                    local.sync()?;
                }
                interrupt(InterruptionPoint::Guard, failure)?;
                public.finish()?;
                endpoints.check()?;
                local.write(PIN, &bytes(&ready.pin)?)?;
                local.sync()?;
                interrupt(InterruptionPoint::Pin, failure)?;
                public.finish()?;
                endpoints.check()?;
                // Only this point has a durable selected guard and pin. An intent
                // or pin signature is never usable as a completion receipt.
                let completed = if let Some(completed) = &local.completed {
                    completed.clone()
                } else {
                    let mut completed = Ready {
                        version: VERSION,
                        selection: ready.selection.clone(),
                        guard: ready.guard.clone(),
                        pin: ready.pin.clone(),
                        ready_at: crate::identity::now(),
                        proof: ready.selection.proof.clone(),
                    };
                    completed.proof = owner.sign(
                        Purpose::TrustTransition,
                        completed.selection.content.epoch,
                        &completed.frame()?,
                    )?;
                    completed.verify(self, expected, pinned, component)?;
                    completed
                };
                local.write(RECEIPT, &bytes(&completed)?)?;
                local.completed = Some(completed.clone());
                local.sync()?;
                interrupt(InterruptionPoint::Receipt, failure)?;
                endpoints.check()?;
                Ok(completed)
            },
        )
    }
}

fn optional_delivery_record(directory: &File) -> Result<Option<Vec<u8>>> {
    let name = activation::delivery::INTENT_FILE;
    match rustix::fs::statat(directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(_) => Err("local delivery preparation metadata unavailable"),
        Ok(_) => staging::bounded(directory, name, 64 * 1024 * 1024).map(Some),
    }
}
pub(super) fn read_delivery_record(ready: &Ready) -> Result<Option<Vec<u8>>> {
    let (directory, binding) = prepared_directory(&ready.selection.content.directory.path)?;
    if binding != ready.selection.content.directory {
        return Err("local delivery directory differs from selected custody");
    }
    let bytes = optional_delivery_record(&directory)?;
    if prepared_directory(&binding.path)?.1 != binding {
        return Err("local delivery directory changed");
    }
    Ok(bytes)
}
pub(super) fn inspect_delivery_preparation(
    permit: &Permit,
    ready: &Ready,
    pinned: &Trust,
    authority: Option<&activation::delivery::AuthorizedPreparation>,
) -> Result<()> {
    let record = authority.map(|a| a.record_bytes()).transpose()?;
    let mut local = Local::open_inner(
        permit,
        &ready.selection.content.component,
        &permit.fingerprint()?,
        pinned,
        record,
    )?;
    if local
        .completed
        .as_ref()
        .map(Ready::fingerprint)
        .transpose()?
        != Some(ready.fingerprint()?)
    {
        return Err("local delivery requires the exact completed local readiness receipt");
    }
    local.check()
}
pub(super) fn publish_delivery_preparation(
    authority: &activation::delivery::AuthorizedPreparation,
    pinned: &Trust,
    mut before: impl FnMut() -> Result<()>,
    failure: Option<activation::delivery::InterruptionPoint>,
) -> Result<()> {
    use activation::delivery::{interrupt, InterruptionPoint, INTENT_FILE};
    let ready = authority.ready()?;
    let permit = authority.permit();
    let bytes = authority.record_bytes()?;
    let mut local = Local::open_inner(
        permit,
        authority.component(),
        &permit.fingerprint()?,
        pinned,
        Some(bytes.clone()),
    )?;
    if local
        .completed
        .as_ref()
        .map(Ready::fingerprint)
        .transpose()?
        != Some(ready.fingerprint()?)
    {
        return Err("local delivery requires the exact completed local readiness receipt");
    }
    local.check()?;
    before()?;
    match optional_delivery_record(&local.directory)? {
        Some(retained) if retained == bytes => {
            staging::open_at(
                &local.directory,
                &staging::cstr(std::ffi::OsStr::new(INTENT_FILE))?,
                false,
            )?
            .sync_all()
            .map_err(|_| {
                "local delivery preparation file durability uncertain; preserve evidence"
            })?;
        }
        Some(_) => return Err("local delivery preparation conflicts with retained bytes"),
        None => staging::write_new(&local.directory, INTENT_FILE, &bytes)?,
    }
    interrupt(InterruptionPoint::IntentFile, failure)?;
    local.directory.sync_all().map_err(|_| {
        "local delivery preparation directory durability uncertain; preserve evidence"
    })?;
    interrupt(InterruptionPoint::IntentDirectory, failure)?;
    local.check()?;
    before()
}

pub(super) fn retained_readiness_files(ready: &Ready) -> Result<Vec<(&'static str, Vec<u8>)>> {
    Ok(vec![
        (INTENT, bytes(&ready.intent())?),
        (PIN, bytes(&ready.pin)?),
        (RECEIPT, bytes(ready)?),
    ])
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_prepared_directory_preserves_quarantine_and_rejects_aliases_and_weak_custody() {
        let root = tempfile::tempdir().unwrap();
        let output = root.path().canonicalize().unwrap().join("prepared");
        std::fs::create_dir(&output).unwrap();
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o700)).unwrap();
        let marker = output.join(crate::quarantine::MARKER);
        std::fs::write(&marker, b"retained quarantine marker").unwrap();
        assert!(staging::parent(&output).is_err());
        let (_, before) = prepared_directory(&output).unwrap();
        assert_eq!(before.path, output.canonicalize().unwrap());
        assert_eq!(
            std::fs::read(&marker).unwrap(),
            b"retained quarantine marker"
        );
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&output, &alias).unwrap();
        assert!(prepared_directory(&alias).is_err());
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepared_directory(&output).is_err());
    }
}
