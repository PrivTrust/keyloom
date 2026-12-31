//! Node-bound local denial state. A separate signed atomic file never needs
//! customer keys or a consensus write. Initialization is explicit and exclusive.
use crate::{
    audit::{Envelope, Stream},
    audit_delivery::{Acknowledgement, Cursor, DeliveryRequest},
    audit_outbox::Limits,
    denial_audit::Batch,
    envelope::StorageCipher,
    integrity::{Identity, Proof, Purpose, Trust},
};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
type Result<T> = std::result::Result<T, &'static str>;
const RESERVE: u64 = 128 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub directory: PathBuf,
    pub database_id: String,
    pub limits: Limits,
}
impl Descriptor {
    fn validate(&self) -> Result<()> {
        self.limits.validate()?;
        if !self.directory.is_absolute()
            || !id(&self.database_id)
            || self.limits.max_pending_events > 256
            || self.limits.max_pending_bytes > 4 * 1024 * 1024
            || self.limits.retain_acknowledged_events != 0
            || self.limits.retain_acknowledged_bytes != 0
        {
            return Err("invalid local audit descriptor");
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u32,
    admission: crate::admission::Binding,
    scope: String,
    node: u64,
    database_id: String,
    trust_sha384: String,
    recipient_id: String,
    cipher: StorageCipher,
    limits: Limits,
    delivery: Option<Cursor>,
    reserve_events: u64,
    reserve_bytes: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    policy: Policy,
    revision: u64,
    allocated: u64,
    events: Vec<Envelope>,
    cursor: Option<Cursor>,
    pending: Option<Batch>,
    last_batch: Option<(String, String)>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    content: Content,
    proof: Proof,
}
#[derive(Clone, Debug, Serialize)]
pub struct Statistics {
    pub database_id: String,
    pub revision: u64,
    pub allocated: u64,
    pub acknowledged: u64,
    pub receiver_counter: u64,
    pub pending_events: usize,
    pub pending_bytes: u64,
    pub buffered_counts: u64,
    pub counter_saturated: bool,
    pub emergency_reserve_events: u64,
    pub emergency_reserve_bytes: u64,
}
pub struct LocalOutbox {
    source: Arc<Identity>,
    policy: Policy,
    path: PathBuf,
    file: File,
    anchor: File,
    parent: File,
}
/// One shared retry owner serializes periodic and emergency flushes. A failed
/// batch cannot be overtaken and lose the immediate-retry deduplication anchor.
#[derive(Clone)]
pub struct Recorder {
    outbox: Arc<std::sync::Mutex<LocalOutbox>>,
    retries: Arc<std::sync::Mutex<Option<Batch>>>,
}
impl Recorder {
    pub fn from_outbox(outbox: LocalOutbox) -> Self {
        Self {
            outbox: Arc::new(std::sync::Mutex::new(outbox)),
            retries: Arc::new(std::sync::Mutex::new(None)),
        }
    }
    pub(crate) fn require_source(&self, source: &Identity, cipher: StorageCipher) -> Result<()> {
        let store = self
            .outbox
            .lock()
            .map_err(|_| "local audit lock unavailable")?;
        if store.policy.scope != source.scope()
            || store.policy.node != source.node_id()
            || store.policy.trust_sha384 != source.verifier().trust_digest()
            || store.policy.recipient_id != source.audit_recipient().id()
            || store.policy.cipher != cipher
        {
            return Err("local audit recorder source mismatch");
        }
        Ok(())
    }
    fn flush_report(
        &self,
        collector: &crate::denial_audit::Collector,
        report: bool,
    ) -> (Result<bool>, Option<Statistics>, Option<Batch>) {
        let Ok(mut inflight) = self.retries.lock() else {
            return (Err("local audit retry lock unavailable"), None, None);
        };
        let Ok(mut store) = self.outbox.lock() else {
            return (Err("local audit lock unavailable"), None, inflight.clone());
        };
        let result = store.flush(collector, &mut inflight);
        let stats = if report {
            store.statistics().ok()
        } else {
            None
        };
        (result, stats, inflight.clone())
    }
    pub(crate) fn emergency(
        &self,
        collector: &crate::denial_audit::Collector,
        lifecycle: crate::lifecycle_audit::Lifecycle,
        actor: Option<&str>,
    ) -> crate::lifecycle_audit::Recording {
        self.emergency_observed(collector, lifecycle, actor, crate::identity::now())
    }
    pub(crate) fn emergency_observed(
        &self,
        collector: &crate::denial_audit::Collector,
        lifecycle: crate::lifecycle_audit::Lifecycle,
        actor: Option<&str>,
        observed_at: u64,
    ) -> crate::lifecycle_audit::Recording {
        use crate::lifecycle_audit::Recording;
        let Ok(mut inflight) = self.retries.lock() else {
            return Recording::Buffered;
        };
        let Ok(mut store) = self.outbox.lock() else {
            return Recording::Buffered;
        };
        // First resolve a previous uncertain batch, then drain any new counters.
        // Both flushes share this lock: the current incident is covered whether
        // the periodic worker captured it before or after this call began.
        if store.flush(collector, &mut inflight).is_err()
            || store.flush(collector, &mut inflight).is_err()
        {
            return Recording::Buffered;
        }
        // The periodic worker may already have drained this incident. Empty
        // counters alone are not a durability proof: verify current custody and
        // signed state even when both flushes were no-ops.
        if store.load().is_err() || store.sync().is_err() {
            return Recording::Buffered;
        }
        match store.append_lifecycle(lifecycle, actor, observed_at) {
            Ok(Some(record)) => record,
            Ok(None) => Recording::Aggregate,
            Err(_) => {
                // An exact append may have committed before an uncertain sync.
                // Report only the lower-detail evidence that can be reverified.
                if store.load().is_ok() && store.sync().is_ok() {
                    Recording::Aggregate
                } else {
                    Recording::Buffered
                }
            }
        }
    }
}
pub struct Prepared {
    outbox: Arc<std::sync::Mutex<LocalOutbox>>,
    retries: Arc<std::sync::Mutex<Option<Batch>>>,
    delivery: Option<(Trust, String, Arc<crate::audit_transport::Client>)>,
}
impl Prepared {
    pub fn recorder(&self) -> Recorder {
        Recorder {
            outbox: self.outbox.clone(),
            retries: self.retries.clone(),
        }
    }
    pub fn policy(&self) -> Result<serde_json::Value> {
        let outbox = self
            .outbox
            .lock()
            .map_err(|_| "local audit lock unavailable")?;
        Ok(public_policy(
            outbox.policy.limits,
            outbox.policy.delivery.is_some(),
        ))
    }
    pub fn provision(
        directory: &Path,
        source: Arc<Identity>,
        cipher: StorageCipher,
        publisher: Option<&crate::audit_publisher::Prepared>,
    ) -> Result<Descriptor> {
        let delivery = publisher
            .map(|publisher| publisher.local_receiver(source.clone()))
            .transpose()?;
        let receiver = delivery.as_ref().map(|(trust, id, _)| (trust, id.as_str()));
        let (_outbox, descriptor) = LocalOutbox::create(
            directory,
            source,
            cipher,
            LocalOutbox::default_limits(),
            receiver,
        )?;
        Ok(descriptor)
    }
    pub fn load(
        path: &Path,
        source: Arc<Identity>,
        cipher: StorageCipher,
        publisher: Option<&crate::audit_publisher::Prepared>,
    ) -> Result<Self> {
        let descriptor: Descriptor =
            serde_json::from_slice(&crate::integrity::read_file(path, false)?)
                .map_err(|_| "invalid local audit configuration")?;
        let delivery = publisher
            .map(|publisher| publisher.local_receiver(source.clone()))
            .transpose()?;
        let receiver = delivery.as_ref().map(|(trust, id, _)| (trust, id.as_str()));
        let outbox = LocalOutbox::open(&descriptor, source, cipher, receiver)?;
        Ok(Self {
            outbox: Arc::new(std::sync::Mutex::new(outbox)),
            retries: Arc::new(std::sync::Mutex::new(None)),
            delivery: delivery.map(|(trust, id, client)| (trust, id, Arc::new(client))),
        })
    }
    pub async fn run(
        self,
        collector: Arc<crate::denial_audit::Collector>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<()> {
        let (finish, rx) = tokio::sync::watch::channel(false);
        let mut flush = tokio::spawn(flush_loop(self.recorder(), collector, rx.clone()));
        let mut publish = tokio::spawn(delivery_loop(self.outbox, self.delivery, rx));
        let (flush_done, publish_done, healthy) = tokio::select! {
            _=async {if !*stop.borrow(){let _=stop.changed().await;}}=>(false,false,true),
            _=&mut flush=>(true,false,false),
            _=&mut publish=>(false,true,false),
        };
        let _ = finish.send(true);
        let flush_ok = if flush_done {
            false
        } else {
            flush.await.is_ok_and(|result| result.is_ok())
        };
        let publish_ok = if publish_done {
            false
        } else {
            publish.await.is_ok_and(|result| result.is_ok())
        };
        if healthy && flush_ok && publish_ok {
            Ok(())
        } else {
            Err("local audit worker stopped unexpectedly or could not flush")
        }
    }
}
async fn stopped(stop: &mut tokio::sync::watch::Receiver<bool>, delay: u64) -> bool {
    if *stop.borrow() || stop.has_changed().is_err() {
        return true;
    }
    tokio::select! {_=tokio::time::sleep(std::time::Duration::from_millis(delay))=>false,_=stop.changed()=>true}
}
async fn flush_loop(
    recorder: Recorder,
    collector: Arc<crate::denial_audit::Collector>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let mut last_report = tokio::time::Instant::now();
    let mut failures = 0u64;
    loop {
        let quitting = stopped(&mut stop, 1000).await;
        let recorder = recorder.clone();
        let input = collector.clone();
        let report = quitting || last_report.elapsed() >= std::time::Duration::from_secs(30);
        let (result, stats, inflight) =
            tokio::task::spawn_blocking(move || recorder.flush_report(&input, report))
                .await
                .map_err(|_| "local audit flush worker failed")?;
        if result.is_err() {
            failures = failures.saturating_add(1);
        }
        if report {
            eprintln!(
                "{}",
                serde_json::json!({"component":"local_audit","state":if quitting{"stopped"}else{"running"},"durable_state":stats,"flush_failures":failures,"unresolved_batch":inflight.as_ref(),"memory_only_counts":collector.pending(),"application_rng":crate::crypto::randomness_statistics()})
            );
            last_report = tokio::time::Instant::now();
        }
        if quitting {
            return result.map(|_| ());
        }
    }
}
async fn delivery_loop(
    outbox: Arc<std::sync::Mutex<LocalOutbox>>,
    delivery: Option<(Trust, String, Arc<crate::audit_transport::Client>)>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let Some((receiver, database, client)) = delivery else {
        let _ = stop.changed().await;
        return Ok(());
    };
    let mut delay = 0;
    loop {
        if stopped(&mut stop, delay).await {
            return Ok(());
        }
        let store = outbox.clone();
        let pending = tokio::task::spawn_blocking(move || {
            let mut store = store.lock().map_err(|_| "local audit lock unavailable")?;
            store.freeze()?;
            store.pending()
        })
        .await
        .map_err(|_| "local audit sender worker failed")?;
        let (cursor, request) = match pending {
            Ok(Some(pending)) => pending,
            Ok(None) => {
                delay = 1000;
                continue;
            }
            Err(_) => {
                delay = 2000;
                continue;
            }
        };
        match client.deliver(&request, Some(&database)).await {
            Ok(receipt) => {
                let store = outbox.clone();
                let trust = receiver.clone();
                let result = tokio::task::spawn_blocking(move || {
                    store
                        .lock()
                        .map_err(|_| "local audit lock unavailable")?
                        .acknowledge(&trust, &cursor, &request, &receipt)
                })
                .await
                .map_err(|_| "local audit acknowledgement worker failed")?;
                delay = if result.is_ok() { 0 } else { 2000 };
            }
            Err(_) => delay = 2000,
        }
    }
}
/// Development/explicitly unconfigured mode only: cumulative bounded counters
/// are reported, never described as durable audit records or acknowledgements.
pub async fn report_memory(
    collector: Arc<crate::denial_audit::Collector>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        let quitting = stopped(&mut stop, 30000).await;
        eprintln!(
            "{}",
            serde_json::json!({"component":"local_audit","state":if quitting{"stopped"}else{"memory_only"},"audit_durable":false,"memory_only_counts":collector.pending(),"application_rng":crate::crypto::randomness_statistics()})
        );
        if quitting {
            break;
        }
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options
}
fn check_file(path: &Path, file: &File, max: u64) -> Result<()> {
    let observed = std::fs::symlink_metadata(path).map_err(|_| "local audit path unavailable")?;
    let expected = file
        .metadata()
        .map_err(|_| "local audit file unavailable")?;
    if !observed.is_file()
        || observed.nlink() != 1
        || observed.dev() != expected.dev()
        || observed.ino() != expected.ino()
        || observed.permissions().mode() & 0o077 != 0
        || observed.len() > max
    {
        return Err("local audit file custody changed");
    }
    Ok(())
}
fn validate_content(content: &Content, policy: &Policy, source: &Trust) -> Result<()> {
    if content.policy != *policy
        || content.revision > i64::MAX as u64
        || content.allocated > i64::MAX as u64
        || content.events.len() as u64 > policy.limits.max_pending_events
    {
        return Err("local audit state policy mismatch");
    }
    match (&content.cursor, &policy.delivery) {
        (Some(cursor), Some(expected)) => cursor.require_policy(expected)?,
        (None, None) => {}
        _ => return Err("local audit delivery policy mismatch"),
    }
    if let Some(pending) = &content.pending {
        pending.validate()?;
    }
    if let Some((batch, digest)) = &content.last_batch {
        if !id(batch)
            || digest.len() != 96
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid local batch checkpoint");
        }
    }
    let acknowledged = content
        .cursor
        .as_ref()
        .map_or(0, |c| c.acknowledged_sequence());
    if acknowledged > content.allocated
        || content.allocated - acknowledged != content.events.len() as u64
        || content
            .cursor
            .as_ref()
            .is_some_and(|c| c.pruned_through() != acknowledged)
    {
        return Err("local audit sequence gap");
    }
    let mut bytes = 0;
    for (index, event) in content.events.iter().enumerate() {
        event.verify(source)?;
        if event.header.stream != Stream::Local
            || event.header.node_id != policy.node
            || event.header.recipient_id != policy.recipient_id
            || event.header.cipher != policy.cipher
            || event.header.sequence != acknowledged + index as u64 + 1
        {
            return Err("local audit event binding mismatch");
        }
        bytes += event.encode()?.len() as u64;
    }
    if bytes > policy.limits.max_pending_bytes {
        return Err("local audit queue byte limit exceeded");
    }
    Ok(())
}
fn reserve_events(limits: Limits) -> u64 {
    4u64.min(limits.max_pending_events.saturating_sub(1))
        .min((limits.max_pending_bytes / crate::audit::MAX_ENVELOPE_BYTES as u64).saturating_sub(1))
}
pub(crate) fn public_policy(limits: Limits, delivery_configured: bool) -> serde_json::Value {
    let reserve_events = reserve_events(limits);
    serde_json::json!({"version":2,"limits":limits,"delivery_configured":delivery_configured,"count_metadata_plaintext":true,"emergency_reserve_events":reserve_events,"emergency_reserve_bytes":reserve_events*crate::audit::MAX_ENVELOPE_BYTES as u64})
}
impl LocalOutbox {
    pub fn default_limits() -> Limits {
        Limits {
            max_pending_events: 128,
            max_pending_bytes: 2 * 1024 * 1024,
            retain_acknowledged_events: 0,
            retain_acknowledged_bytes: 0,
        }
    }
    fn policy(
        descriptor: &Descriptor,
        source: &Identity,
        cipher: StorageCipher,
        receiver: Option<(&Trust, &str)>,
        admission: crate::admission::Binding,
    ) -> Result<Policy> {
        descriptor.validate()?;
        admission.validate(
            crate::admission::Kind::LocalAudit,
            source.scope(),
            source.node_id(),
        )?;
        let delivery = receiver
            .map(|(trust, database)| {
                Cursor::with_limits(source, Stream::Local, trust, database, descriptor.limits)
            })
            .transpose()?;
        let reserve_events = reserve_events(descriptor.limits);
        Ok(Policy {
            version: 3,
            admission,
            scope: source.scope().into(),
            node: source.node_id(),
            database_id: descriptor.database_id.clone(),
            trust_sha384: source.verifier().trust_digest().into(),
            recipient_id: source.audit_recipient().id().into(),
            cipher,
            limits: descriptor.limits,
            delivery,
            reserve_events,
            reserve_bytes: reserve_events * crate::audit::MAX_ENVELOPE_BYTES as u64,
        })
    }
    pub fn create(
        directory: &Path,
        source: Arc<Identity>,
        cipher: StorageCipher,
        limits: Limits,
        receiver: Option<(&Trust, &str)>,
    ) -> Result<(Self, Descriptor)> {
        crate::quarantine::reject(directory)?;
        if !directory.is_absolute() {
            return Err("local audit directory must be absolute");
        }
        let descriptor = Descriptor {
            directory: directory.into(),
            database_id: hex(&crate::crypto::random::<16>()?),
            limits,
        };
        let binding = crate::admission::Binding::new(crate::admission::Kind::LocalAudit, &source)?;
        let policy = Self::policy(&descriptor, &source, cipher, receiver, binding)?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .map_err(|_| "local audit directory must be new")?;
        let parent = File::open(directory).map_err(|_| "local audit directory unavailable")?;
        let anchor = private_options()
            .create_new(true)
            .open(directory.join("denials.lock"))
            .map_err(|_| "local audit anchor unavailable")?;
        anchor
            .try_lock_exclusive()
            .map_err(|_| "local audit already in use")?;
        let encoded =
            serde_json::to_vec(&policy).map_err(|_| "local audit anchor encoding failed")?;
        let guard = crate::admission::Guard::active(policy.admission.clone(), &encoded, &source)?;
        crate::admission::create(&directory.join("denials.admission.json"), &guard)?;
        (&anchor)
            .write_all(&encoded)
            .map_err(|_| "local audit anchor persistence failed")?;
        anchor
            .sync_all()
            .map_err(|_| "local audit anchor sync failed")?;
        parent
            .sync_all()
            .map_err(|_| "local audit directory sync failed")?;
        let path = directory.join("denials.json");
        let file = private_options()
            .create_new(true)
            .open(&path)
            .map_err(|_| "local audit file unavailable")?;
        let mut outbox = Self {
            source,
            policy: policy.clone(),
            path,
            file,
            anchor,
            parent,
        };
        let content = Content {
            policy: policy.clone(),
            revision: 0,
            allocated: 0,
            events: Vec::new(),
            cursor: policy.delivery.clone(),
            pending: None,
            last_batch: None,
        };
        outbox.write_document(content)?;
        if let Some(parent) = directory.parent() {
            File::open(parent)
                .and_then(|f| f.sync_all())
                .map_err(|_| "local audit parent sync failed")?;
        }
        outbox.custody()?;
        Ok((outbox, descriptor))
    }
    pub fn open(
        descriptor: &Descriptor,
        source: Arc<Identity>,
        cipher: StorageCipher,
        receiver: Option<(&Trust, &str)>,
    ) -> Result<Self> {
        crate::quarantine::reject(&descriptor.directory)?;
        let directory = descriptor
            .directory
            .canonicalize()
            .map_err(|_| "local audit directory unavailable")?;
        let parent = File::open(&directory).map_err(|_| "local audit directory unavailable")?;
        let anchor = private_options()
            .open(directory.join("denials.lock"))
            .map_err(|_| "local audit anchor missing; explicit recovery required")?;
        anchor
            .try_lock_exclusive()
            .map_err(|_| "local audit already in use")?;
        let encoded = crate::integrity::read_file(&directory.join("denials.lock"), true)?;
        let declared: Policy = serde_json::from_slice(&encoded)
            .map_err(|_| "unsupported local audit anchor; guarded development state required")?;
        let policy = Self::policy(descriptor, &source, cipher, receiver, declared.admission)?;
        let guard = crate::admission::read(&directory.join("denials.admission.json"))?;
        guard.bind(
            &policy.admission,
            &encoded,
            source.verifier(),
            source.audit_recipient().id(),
        )?;
        crate::admission::admit_at(
            &directory.join("denials.admission.json"),
            &guard,
            source.verifier(),
            source.audit_recipient().id(),
        )?;
        let path = directory.join("denials.json");
        let file = private_options()
            .open(&path)
            .map_err(|_| "local audit state missing; explicit recovery required")?;
        let mut outbox = Self {
            source,
            policy,
            path,
            file,
            anchor,
            parent,
        };
        outbox.load()?;
        if outbox
            .path
            .with_file_name("denials.pending")
            .symlink_metadata()
            .is_ok()
        {
            return Err("interrupted local audit write; explicit recovery required");
        }
        Ok(outbox)
    }
    fn limit(&self) -> u64 {
        self.policy.limits.max_pending_bytes + RESERVE
    }
    fn custody(&self) -> Result<()> {
        let directory = self.path.parent().ok_or("invalid local audit directory")?;
        let current = std::fs::metadata(directory).map_err(|_| "local audit directory missing")?;
        let expected = self
            .parent
            .metadata()
            .map_err(|_| "local audit directory unavailable")?;
        if !current.is_dir()
            || current.dev() != expected.dev()
            || current.ino() != expected.ino()
            || current.permissions().mode() & 0o077 != 0
        {
            return Err("local audit directory custody changed");
        }
        check_file(&self.path, &self.file, self.limit())?;
        let path = directory.join("denials.lock");
        check_file(&path, &self.anchor, 8192)?;
        let expected =
            serde_json::to_vec(&self.policy).map_err(|_| "local audit anchor encoding failed")?;
        // Use an independent descriptor: flock custody must not depend on an
        // incidental shared file offset after an earlier verification.
        let bytes_on_path = crate::integrity::read_file(&path, true)?;
        if bytes_on_path.as_slice() != expected {
            return Err("local audit anchor policy mismatch");
        }
        let guard = crate::admission::read(&directory.join("denials.admission.json"))?;
        guard.bind(
            &self.policy.admission,
            &expected,
            self.source.verifier(),
            self.source.audit_recipient().id(),
        )?;
        crate::admission::admit_at(
            &directory.join("denials.admission.json"),
            &guard,
            self.source.verifier(),
            self.source.audit_recipient().id(),
        )?;
        Ok(())
    }
    fn message(content: &Content) -> Result<Vec<u8>> {
        serde_json::to_vec(&("keyloom:local-denial-state:v3", content))
            .map_err(|_| "local audit state encoding failed")
    }
    fn validate(&self, content: &Content) -> Result<()> {
        validate_content(content, &self.policy, self.source.verifier())
    }
    fn load(&mut self) -> Result<Content> {
        self.custody()?;
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|_| "local audit state unavailable")?;
        let mut bytes = Vec::new();
        let limit = self.limit();
        (&mut self.file)
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "local audit state unavailable")?;
        if bytes.is_empty() || bytes.len() as u64 > limit {
            return Err("local audit state missing or oversized");
        }
        let document: Document =
            serde_json::from_slice(&bytes).map_err(|_| "invalid local audit state")?;
        if document.proof.node_id != self.source.node_id() {
            return Err("local audit signer node mismatch");
        }
        self.source.verify(
            Purpose::LocalAuditState,
            document.content.revision,
            &Self::message(&document.content)?,
            &document.proof,
        )?;
        self.validate(&document.content)?;
        self.custody()?;
        Ok(document.content)
    }
    fn sync(&self) -> Result<()> {
        self.file
            .sync_all()
            .and_then(|_| self.parent.sync_all())
            .map_err(|_| "local audit sync failed")
    }
    fn write_document(&mut self, content: Content) -> Result<()> {
        let proof = self.source.sign(
            Purpose::LocalAuditState,
            content.revision,
            &Self::message(&content)?,
        )?;
        let encoded = serde_json::to_vec(&Document { content, proof })
            .map_err(|_| "local audit encoding failed")?;
        if encoded.len() as u64 > self.limit() {
            return Err("local audit file limit exceeded");
        }
        self.file
            .write_all(&encoded)
            .map_err(|_| "local audit initialization failed")?;
        self.file
            .sync_all()
            .map_err(|_| "local audit initialization sync failed")
    }
    fn commit(&mut self, mut content: Content) -> Result<()> {
        self.custody()?;
        content.revision = content
            .revision
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or("local audit revision exhausted")?;
        self.validate(&content)?;
        let proof = self.source.sign(
            Purpose::LocalAuditState,
            content.revision,
            &Self::message(&content)?,
        )?;
        let encoded = serde_json::to_vec(&Document { content, proof })
            .map_err(|_| "local audit encoding failed")?;
        if encoded.len() as u64 > self.limit() {
            return Err("local audit file limit exceeded");
        }
        // One reserved temporary name bounds crash leftovers. Never adopt or
        // overwrite an existing temporary file; recovery is explicit.
        let path = self.path.with_file_name("denials.pending");
        let mut created = false;
        let result = (|| {
            let mut file = private_options()
                .create_new(true)
                .open(&path)
                .map_err(|_| "local audit temporary file unavailable")?;
            created = true;
            file.write_all(&encoded)
                .and_then(|_| file.sync_all())
                .map_err(|_| "local audit temporary sync failed")?;
            self.custody()?;
            std::fs::rename(&path, &self.path).map_err(|_| "local audit publication failed")?;
            created = false; // Publication consumed the temporary name.
            self.file = file;
            self.sync()?;
            self.custody()
        })();
        if result.is_err() && created {
            let _ = std::fs::remove_file(path);
        }
        result
    }
    /// Only retry the unresolved batch unchanged. A different payload under the
    /// same ID is rejected, and caller memory is cleared only after this succeeds.
    pub fn ingest(&mut self, batch: &Batch) -> Result<()> {
        batch.validate()?;
        let mut content = self.load()?;
        let digest = crate::identity::fingerprint(
            &serde_json::to_vec(batch).map_err(|_| "denial batch encoding failed")?,
        );
        if let Some((id, previous)) = &content.last_batch {
            if id == &batch.batch_id {
                if previous != &digest {
                    return Err("local batch retry changed");
                }
                self.sync()?;
                return Ok(());
            }
        }
        match &mut content.pending {
            Some(pending) => pending.merge(batch)?,
            None => content.pending = Some(batch.clone()),
        }
        content.last_batch = Some((batch.batch_id.clone(), digest));
        self.commit(content)
    }
    /// Caller retains an unchanged unresolved batch across failures. Fresh
    /// counters accumulate separately until that exact batch is confirmed durable.
    pub fn flush(
        &mut self,
        collector: &crate::denial_audit::Collector,
        inflight: &mut Option<Batch>,
    ) -> Result<bool> {
        if inflight.is_none() {
            if collector.pending().is_empty() {
                return Ok(false);
            }
            *inflight = collector.take(hex(&crate::crypto::random::<16>()?));
        }
        let Some(batch) = inflight.as_ref() else {
            return Ok(false);
        };
        self.ingest(batch)?;
        *inflight = None;
        Ok(true)
    }
    pub fn freeze(&mut self) -> Result<bool> {
        let mut content = self.load()?;
        let Some(batch) = &content.pending else {
            return Ok(false);
        };
        if content.events.len() as u64
            >= self.policy.limits.max_pending_events - self.policy.reserve_events
        {
            return Ok(false);
        }
        let sequence = content
            .allocated
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or("local audit sequence exhausted")?;
        let event = Envelope::seal(
            &self.source,
            self.source.audit_recipient(),
            self.policy.cipher,
            Stream::Local,
            sequence,
            &serde_json::json!({"operation":"denial_aggregate","state":"recorded","plane":"local","denials":batch}),
        )?;
        let current: u64 = content
            .events
            .iter()
            .map(|e| e.encode().map(|v| v.len() as u64))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .sum();
        if current + event.encode()?.len() as u64
            > self.policy.limits.max_pending_bytes - self.policy.reserve_bytes
        {
            return Ok(false);
        }
        content.events.push(event);
        content.allocated = sequence;
        content.pending = None;
        self.commit(content)?;
        Ok(true)
    }
    fn append_lifecycle(
        &mut self,
        lifecycle: crate::lifecycle_audit::Lifecycle,
        actor: Option<&str>,
        observed_at: u64,
    ) -> Result<Option<crate::lifecycle_audit::Recording>> {
        let mut content = self.load()?;
        if content.events.len() as u64 >= self.policy.limits.max_pending_events {
            return Ok(None);
        }
        let sequence = content
            .allocated
            .checked_add(1)
            .filter(|s| *s <= i64::MAX as u64)
            .ok_or("local audit sequence exhausted")?;
        let mut event = serde_json::json!({"timestamp":observed_at.clamp(1,i64::MAX as u64),"operation":lifecycle.operation(),"plane":lifecycle.plane(),"kind":lifecycle.event_kind(),"state":"key_cleared"});
        if let Some(actor) = actor {
            event["caller"] = actor.into();
        }
        let envelope = Envelope::seal(
            &self.source,
            self.source.audit_recipient(),
            self.policy.cipher,
            Stream::Local,
            sequence,
            &event,
        )?;
        let bytes = content.events.iter().try_fold(0u64, |sum, e| {
            Ok::<_, &'static str>(sum + e.encode()?.len() as u64)
        })?;
        if bytes + envelope.encode()?.len() as u64 > self.policy.limits.max_pending_bytes {
            return Ok(None);
        }
        let id = envelope.header.event_id.clone();
        content.allocated = sequence;
        content.events.push(envelope);
        self.commit(content)?;
        Ok(Some(crate::lifecycle_audit::Recording::Exact {
            local_sequence: sequence,
            local_event_id: id,
        }))
    }
    pub fn pending(&mut self) -> Result<Option<(Cursor, DeliveryRequest)>> {
        let content = self.load()?;
        let Some(event) = content.events.first() else {
            return Ok(None);
        };
        let cursor = content
            .cursor
            .ok_or("local audit delivery is not configured")?;
        let request = DeliveryRequest::new(&self.source, event.clone(), cursor.receiver_counter())?;
        Ok(Some((cursor, request)))
    }
    pub fn acknowledge(
        &mut self,
        receiver: &Trust,
        expected: &Cursor,
        request: &DeliveryRequest,
        receipt: &Acknowledgement,
    ) -> Result<()> {
        let mut content = self.load()?;
        if content.cursor.as_ref() != Some(expected)
            || content
                .events
                .first()
                .is_none_or(|event| event.encode().ok() != request.envelope.encode().ok())
        {
            return Err("local audit pending checkpoint changed");
        }
        let next = expected.advance(self.source.verifier(), receiver, request, receipt)?;
        content.cursor = Some(next.prune_through(next.acknowledged_sequence())?);
        content.events.remove(0);
        self.commit(content)
    }
    pub fn statistics(&mut self) -> Result<Statistics> {
        let content = self.load()?;
        let (buffered_counts, counter_saturated) = content
            .pending
            .as_ref()
            .map(|batch| batch.total_count())
            .unwrap_or((0, false));
        Ok(Statistics {
            database_id: self.policy.database_id.clone(),
            revision: content.revision,
            allocated: content.allocated,
            acknowledged: content
                .cursor
                .as_ref()
                .map_or(0, |c| c.acknowledged_sequence()),
            receiver_counter: content.cursor.as_ref().map_or(0, |c| c.receiver_counter()),
            pending_events: content.events.len(),
            pending_bytes: content
                .events
                .iter()
                .map(|e| e.encode().map(|v| v.len() as u64))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .sum(),
            buffered_counts,
            counter_saturated,
            emergency_reserve_events: self.policy.reserve_events,
            emergency_reserve_bytes: self.policy.reserve_bytes,
        })
    }
}

pub(crate) fn inspect_retained(
    descriptor: &Descriptor,
    scope: &str,
    node: u64,
    cipher: StorageCipher,
    context: &crate::integrity::inspection::Context,
    sources: &mut crate::integrity::inspection::Sources,
) -> Result<()> {
    descriptor.validate()?;
    sources.absent(descriptor.directory.join("denials.pending"))?;
    let anchor = sources.read(&descriptor.directory.join("denials.lock"), 65536)?;
    let policy: Policy =
        serde_json::from_slice(&anchor).map_err(|_| "unsupported local audit anchor")?;
    policy
        .admission
        .validate(crate::admission::Kind::LocalAudit, scope, node)?;
    crate::integrity::inspection::inspect_admission(
        &descriptor.directory.join("denials.admission.json"),
        &policy.admission,
        &anchor,
        context,
        sources,
    )?;
    let bytes = sources.read(
        &descriptor.directory.join("denials.json"),
        descriptor.limits.max_pending_bytes + RESERVE,
    )?;
    decode_retained(descriptor, scope, node, cipher, context, &anchor, &bytes).map(|_| ())
}
fn decode_retained(
    descriptor: &Descriptor,
    scope: &str,
    node: u64,
    cipher: StorageCipher,
    context: &crate::integrity::inspection::Context,
    anchor: &[u8],
    bytes: &[u8],
) -> Result<(Policy, Document)> {
    descriptor.validate()?;
    if anchor.len() > 65536 || bytes.len() as u64 > descriptor.limits.max_pending_bytes + RESERVE {
        return Err("inspection local audit input exceeds byte bounds");
    }
    let keys = context.keys(scope)?;
    let policy: Policy =
        serde_json::from_slice(anchor).map_err(|_| "inspection local audit anchor invalid")?;
    let reserve_events = reserve_events(descriptor.limits);
    if policy.version != 3
        || policy.scope != scope
        || policy.node != node
        || !keys.current.node_ids().contains(&node)
        || policy.database_id != descriptor.database_id
        || policy.trust_sha384 != keys.current.trust_digest()
        || policy.recipient_id != keys.recipient_id
        || policy.cipher != cipher
        || policy.limits != descriptor.limits
        || policy.reserve_events != reserve_events
        || policy.reserve_bytes != reserve_events * crate::audit::MAX_ENVELOPE_BYTES as u64
        || serde_json::to_vec(&policy).map_err(|_| "inspection local anchor encoding failed")?
            != anchor
    {
        return Err("inspection local audit policy mismatch");
    }
    if let Some(expected) = context.expectations.local.get(&(scope.to_owned(), node)) {
        crate::integrity::inspection::installation::Expectations::delivery(
            policy.delivery.as_ref(),
            expected.as_ref(),
        )?;
    }
    if let Some(cursor) = &policy.delivery {
        context.inspect_cursor(cursor, keys, Stream::Local, node, None)?;
    }
    let document: Document =
        serde_json::from_slice(bytes).map_err(|_| "inspection local audit document invalid")?;
    if document.proof.node_id != node {
        return Err("inspection local audit signer mismatch");
    }
    keys.verify_both(|trust| {
        trust.verify(
            Purpose::LocalAuditState,
            document.content.revision,
            &LocalOutbox::message(&document.content)?,
            &document.proof,
        )?;
        validate_content(&document.content, &policy, trust)
    })?;
    Ok((policy, document))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPreservation {
    pub before_instance_id: String,
    pub after_instance_id: String,
    pub before_guard_sha384: String,
    pub before_revision: u64,
    pub after_revision: u64,
    pub predecessor_content_sha384: String,
}
pub(crate) struct LocalTransformation {
    pub anchor: Vec<u8>,
    pub guard: Vec<u8>,
    pub state: Vec<u8>,
    pub preservation: LocalPreservation,
}
pub(crate) struct LocalRollover<'a> {
    pub descriptor: &'a Descriptor,
    pub scope: &'a str,
    pub node: u64,
    pub cipher: StorageCipher,
    pub context: &'a crate::integrity::inspection::Context,
    pub anchor: &'a [u8],
    pub guard: &'a [u8],
    pub operation: &'a str,
    pub epoch: u64,
    pub state: &'a [u8],
}
impl LocalRollover<'_> {
    fn expected(
        &self,
        binding: crate::admission::Binding,
    ) -> Result<(Policy, Content, LocalPreservation)> {
        let (mut policy, document) = decode_retained(
            self.descriptor,
            self.scope,
            self.node,
            self.cipher,
            self.context,
            self.anchor,
            self.state,
        )?;
        let keys = self.context.keys(self.scope)?;
        let rebind = |cursor: &Cursor| {
            let receiver = self.context.keys(cursor.receiver_scope())?;
            if keys.successor.shares_keys_with(&receiver.successor) {
                return Err("local rollover requires independent audit custody");
            }
            cursor.rollover_receiver(&receiver.current, &receiver.successor)
        };
        let predecessor_content_sha384 = crate::identity::fingerprint(
            &serde_json::to_vec(&("keyloom:local-rollover-preservation:v1", &document.content))
                .map_err(|_| "local rollover preservation encoding failed")?,
        );
        policy
            .admission
            .validate(crate::admission::Kind::LocalAudit, self.scope, self.node)?;
        let guard = crate::admission::Guard::parse(self.guard)?;
        guard.bind(
            &policy.admission,
            self.anchor,
            &keys.current,
            &keys.recipient_id,
        )?;
        guard.verify(&keys.successor, false)?;
        guard.require_active_predecessor()?;
        binding.validate(crate::admission::Kind::LocalAudit, self.scope, self.node)?;
        let before_instance_id = policy.admission.instance_id.clone();
        let after_instance_id = binding.instance_id.clone();
        policy.admission = binding;
        let before_revision = document.content.revision;
        policy.trust_sha384 = keys.successor.trust_digest().into();
        policy.delivery = policy.delivery.as_ref().map(rebind).transpose()?;
        let mut content = document.content;
        content.policy = policy.clone();
        content.cursor = content.cursor.as_ref().map(rebind).transpose()?;
        content.revision = before_revision
            .checked_add(1)
            .filter(|v| *v <= i64::MAX as u64)
            .ok_or("local rollover revision exhausted")?;
        validate_content(&content, &policy, &keys.successor)?;
        let preservation = LocalPreservation {
            before_instance_id,
            after_instance_id,
            before_guard_sha384: crate::identity::fingerprint(self.guard),
            before_revision,
            after_revision: content.revision,
            predecessor_content_sha384,
        };
        Ok((policy, content, preservation))
    }
    pub(crate) fn transform(&self, signer: &Identity) -> Result<LocalTransformation> {
        let keys = self.context.keys(self.scope)?;
        if signer.scope() != self.scope
            || signer.node_id() != self.node
            || signer.verifier().trust_digest() != keys.successor.trust_digest()
            || signer.audit_recipient().id() != keys.recipient_id
        {
            return Err("local rollover signer differs from successor component owner");
        }
        let binding = crate::admission::Binding::new(crate::admission::Kind::LocalAudit, signer)?;
        let (policy, content, _) = self.expected(binding)?;
        let proof = signer.sign(
            Purpose::LocalAuditState,
            content.revision,
            &LocalOutbox::message(&content)?,
        )?;
        let anchor =
            serde_json::to_vec(&policy).map_err(|_| "local rollover anchor encoding failed")?;
        let state = serde_json::to_vec(&Document { content, proof })
            .map_err(|_| "local rollover state encoding failed")?;
        let guard = crate::admission::Guard::staged(
            policy.admission.clone(),
            &anchor,
            signer,
            self.epoch,
            self.operation,
            self.guard,
        )?
        .encode()?;
        let preservation = self.verify(&anchor, &guard, &state)?;
        Ok(LocalTransformation {
            anchor,
            guard,
            state,
            preservation,
        })
    }
    pub(crate) fn verify(
        &self,
        anchor: &[u8],
        guard: &[u8],
        state: &[u8],
    ) -> Result<LocalPreservation> {
        if anchor.len() > 65536
            || state.len() as u64 > self.descriptor.limits.max_pending_bytes + RESERVE
        {
            return Err("local rollover output exceeds byte bounds");
        }
        let header: Policy =
            serde_json::from_slice(anchor).map_err(|_| "invalid transformed local anchor")?;
        let next = crate::admission::Guard::parse(guard)?;
        if next.content.binding != header.admission {
            return Err("local successor guard binding mismatch");
        }
        next.verify_staged(
            self.guard,
            anchor,
            &self.context.keys(self.scope)?.successor,
            &self.context.keys(self.scope)?.recipient_id,
            self.epoch,
            self.operation,
        )?;
        let (policy, expected, preservation) = self.expected(header.admission)?;
        let document: Document =
            serde_json::from_slice(state).map_err(|_| "invalid transformed local audit state")?;
        if serde_json::to_vec(&policy).map_err(|_| "local rollover anchor encoding failed")?
            != anchor
            || serde_json::to_vec(&expected)
                .map_err(|_| "local rollover content encoding failed")?
                != serde_json::to_vec(&document.content)
                    .map_err(|_| "local rollover content encoding failed")?
            || document.proof.node_id != self.node
        {
            return Err("local rollover changed preserved state or component authority");
        }
        self.context.keys(self.scope)?.successor.verify_current(
            Purpose::LocalAuditState,
            document.content.revision,
            &LocalOutbox::message(&document.content)?,
            &document.proof,
        )?;
        Ok(preservation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::denial_audit::{Collector, Kind, Plane};

    fn batch(id: char) -> Batch {
        let collector = Collector::default();
        collector.record(Plane::Customer, Kind::Authentication);
        collector.take(id.to_string().repeat(32)).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_flushes_without_customer_keys_and_drains_on_shutdown() {
        let root = tempfile::tempdir().unwrap();
        let source = Identity::test_cluster("local-worker", &[1]).remove(0);
        let (outbox, descriptor) = LocalOutbox::create(
            &root.path().join("local"),
            source.clone(),
            StorageCipher::default(),
            LocalOutbox::default_limits(),
            None,
        )
        .unwrap();
        let outbox = Arc::new(std::sync::Mutex::new(outbox));
        let collector = Arc::new(Collector::default());
        let prepared = Prepared {
            outbox: outbox.clone(),
            retries: Arc::new(std::sync::Mutex::new(None)),
            delivery: None,
        };
        let (stop, rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(prepared.run(collector.clone(), rx));
        collector.record(Plane::Customer, Kind::Authentication);
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if outbox.lock().unwrap().statistics().unwrap().buffered_counts == 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        collector.record(Plane::Operator, Kind::Unavailable);
        stop.send(true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            outbox.lock().unwrap().statistics().unwrap().buffered_counts,
            2
        );
        drop(outbox);
        let mut reopened =
            LocalOutbox::open(&descriptor, source, StorageCipher::default(), None).unwrap();
        assert_eq!(reopened.statistics().unwrap().buffered_counts, 2);
    }

    #[test]
    fn automatic_and_peer_categories_survive_encrypted_aggregation_and_restart() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let root = tempfile::tempdir().unwrap();
            let provision = crate::audit::Recipient::generate().unwrap();
            let path = root.path().join("recipient-private.json");
            let mut file = private_options().create_new(true).open(&path).unwrap();
            file.write_all(provision.secret_document()).unwrap();
            drop(file);
            let keys = crate::audit::RecipientKeys::load(&path).unwrap();
            let source = Identity::test_cluster_with_recipient(
                "all-local-observations",
                &[1],
                provision.recipient,
            )
            .remove(0);
            let (mut outbox, descriptor) = LocalOutbox::create(
                &root.path().join("local"),
                source.clone(),
                cipher,
                LocalOutbox::default_limits(),
                None,
            )
            .unwrap();
            let collector = Collector::default();
            for kind in [
                Kind::FaultSeal,
                Kind::UncertainCommitSeal,
                Kind::StaleKeyringSeal,
                Kind::UnsealCancelled,
            ] {
                collector.record(Plane::System, kind);
            }
            for kind in [
                Kind::PeerTls,
                Kind::PeerIdentity,
                Kind::PeerProtocol,
                Kind::PeerOverload,
                Kind::PeerTimeout,
                Kind::PeerTransport,
            ] {
                collector.record(Plane::Peer, kind);
            }
            outbox.flush(&collector, &mut None).unwrap();
            assert!(outbox.freeze().unwrap());
            let encoded = outbox.load().unwrap().events[0].encode().unwrap();
            drop(outbox);
            let mut reopened =
                LocalOutbox::open(&descriptor, source.clone(), cipher, None).unwrap();
            let content = reopened.load().unwrap();
            assert_eq!(content.events.len(), 1);
            assert_eq!(content.events[0].encode().unwrap(), encoded);
            let event: serde_json::Value =
                serde_json::from_slice(&content.events[0].open(source.verifier(), &keys).unwrap())
                    .unwrap();
            let batch: Batch = serde_json::from_value(event["denials"].clone()).unwrap();
            batch.validate().unwrap();
            assert_eq!(batch.counts.len(), 10);
            assert_eq!(batch.counts.iter().map(|c| c.count).sum::<u64>(), 10);
            assert!(batch
                .counts
                .iter()
                .all(|c| matches!(c.plane, Plane::System | Plane::Peer)));
        }
    }
    #[test]
    fn emergency_reserve_preserves_exact_records_then_degrades_to_durable_aggregate() {
        use crate::lifecycle_audit::{Lifecycle, Recording};
        for cipher in [StorageCipher::default(), StorageCipher::Aes256Gcm] {
            let root = tempfile::tempdir().unwrap();
            let provision = crate::audit::Recipient::generate().unwrap();
            let keys_path = root.path().join("external-recipient.json");
            let mut keyfile = private_options().create_new(true).open(&keys_path).unwrap();
            keyfile.write_all(provision.secret_document()).unwrap();
            let keys = crate::audit::RecipientKeys::load(&keys_path).unwrap();
            let source = Identity::test_cluster_with_recipient(
                "emergency-reserve",
                &[1],
                provision.recipient,
            )
            .remove(0);
            let mut limits = LocalOutbox::default_limits();
            limits.max_pending_events = 6;
            let (mut outbox, descriptor) = LocalOutbox::create(
                &root.path().join("local"),
                source.clone(),
                cipher,
                limits,
                None,
            )
            .unwrap();
            for id in ['a', 'b'] {
                outbox.ingest(&batch(id)).unwrap();
                assert!(outbox.freeze().unwrap());
            }
            outbox.ingest(&batch('c')).unwrap();
            assert!(
                !outbox.freeze().unwrap(),
                "ordinary records consumed emergency reserve"
            );
            assert_eq!(outbox.statistics().unwrap().emergency_reserve_events, 4);
            let recorder = Recorder::from_outbox(outbox);
            let collector = Collector::default();
            for n in 3..=6 {
                collector.record(Plane::Operator, Kind::SealAuditFailure);
                let recording = recorder.emergency(
                    &collector,
                    Lifecycle::Seal,
                    Some("PRIVATE_EMERGENCY_ACTOR_MARKER"),
                );
                assert!(
                    matches!(recording,Recording::Exact{local_sequence,..} if local_sequence==n)
                );
            }
            collector.record(Plane::Operator, Kind::SealAuditFailure);
            assert_eq!(
                recorder.emergency(&collector, Lifecycle::Seal, None),
                Recording::Aggregate
            );
            {
                let mut outbox = recorder.outbox.lock().unwrap();
                let content = outbox.load().unwrap();
                let decoded: serde_json::Value = serde_json::from_slice(
                    &content.events[2].open(source.verifier(), &keys).unwrap(),
                )
                .unwrap();
                assert_eq!(decoded["caller"], "PRIVATE_EMERGENCY_ACTOR_MARKER");
                assert_eq!(decoded["operation"], "seal");
                assert_eq!(decoded["state"], "key_cleared");
                assert_eq!(decoded["kind"], "shared_audit_unconfirmed");
                assert_eq!(
                    content
                        .pending
                        .unwrap()
                        .counts
                        .iter()
                        .find(|c| c.kind == Kind::SealAuditFailure)
                        .unwrap()
                        .count,
                    5
                );
                let disk = std::fs::read(&outbox.path).unwrap();
                assert!(!disk
                    .windows(b"PRIVATE_EMERGENCY_ACTOR_MARKER".len())
                    .any(|w| w == b"PRIVATE_EMERGENCY_ACTOR_MARKER"));
            }
            drop(recorder);
            let mut reopened = LocalOutbox::open(&descriptor, source, cipher, None).unwrap();
            assert_eq!(reopened.statistics().unwrap().pending_events, 6);
            assert_eq!(reopened.statistics().unwrap().buffered_counts, 6);
        }
    }
    #[test]
    fn drained_lifecycle_counter_does_not_turn_corrupt_state_into_durable_evidence() {
        let root = tempfile::tempdir().unwrap();
        let source = Identity::test_cluster("emergency-custody", &[1]).remove(0);
        let (outbox, descriptor) = LocalOutbox::create(
            &root.path().join("local"),
            source,
            StorageCipher::default(),
            LocalOutbox::default_limits(),
            None,
        )
        .unwrap();
        let recorder = Recorder::from_outbox(outbox);
        let collector = Collector::default();
        collector.record(Plane::Operator, Kind::SealAuditFailure);
        assert!(recorder.flush_report(&collector, false).0.is_ok());
        assert!(collector.pending().is_empty());
        std::fs::write(descriptor.directory.join("denials.json"), b"corrupt").unwrap();
        assert_eq!(
            recorder.emergency(&collector, crate::lifecycle_audit::Lifecycle::Seal, None),
            crate::lifecycle_audit::Recording::Buffered
        );
    }

    #[test]
    fn emergency_flush_does_not_overtake_an_uncertain_periodic_batch() {
        use crate::lifecycle_audit::{Lifecycle, Recording};
        let root = tempfile::tempdir().unwrap();
        let source = Identity::test_cluster("emergency-retry", &[1]).remove(0);
        let (outbox, descriptor) = LocalOutbox::create(
            &root.path().join("local"),
            source,
            StorageCipher::default(),
            LocalOutbox::default_limits(),
            None,
        )
        .unwrap();
        let recorder = Recorder::from_outbox(outbox);
        let collector = Collector::default();
        let temporary = descriptor.directory.join("denials.pending");
        std::fs::write(&temporary, b"interrupted").unwrap();
        collector.record(Plane::Customer, Kind::Authentication);
        assert!(recorder.flush_report(&collector, false).0.is_err());
        let old = recorder.retries.lock().unwrap().clone().unwrap();
        collector.record(Plane::System, Kind::ShutdownAuditFailure);
        assert_eq!(
            recorder.emergency(&collector, Lifecycle::Shutdown, None),
            Recording::Buffered
        );
        assert_eq!(recorder.retries.lock().unwrap().as_ref(), Some(&old));
        std::fs::remove_file(temporary).unwrap();
        assert!(matches!(
            recorder.emergency(&collector, Lifecycle::Shutdown, None),
            Recording::Exact { .. }
        ));
        let content = recorder.outbox.lock().unwrap().load().unwrap();
        assert_eq!(content.pending.unwrap().total_count().0, 2);
        assert!(recorder.retries.lock().unwrap().is_none());
    }

    #[test]
    fn durable_retry_restart_and_policy_binding() {
        for cipher in [StorageCipher::default(), StorageCipher::Aes256Gcm] {
            let root = tempfile::tempdir().unwrap();
            let identities = Identity::test_cluster("local-denials", &[1, 2]);
            let source = identities[0].clone();
            let path = root.path().join("local");
            let (mut outbox, descriptor) = LocalOutbox::create(
                &path,
                source.clone(),
                cipher,
                LocalOutbox::default_limits(),
                None,
            )
            .unwrap();
            assert!(LocalOutbox::open(&descriptor, source.clone(), cipher, None).is_err());
            let original = batch('a');
            outbox.ingest(&original).unwrap();
            outbox.ingest(&original).unwrap();
            assert_eq!(outbox.statistics().unwrap().buffered_counts, 1);
            let mut changed = original.clone();
            changed.counts[0].count = 2;
            assert!(outbox.ingest(&changed).is_err());
            drop(outbox);
            assert!(LocalOutbox::open(&descriptor, identities[1].clone(), cipher, None).is_err());
            let mut wrong = descriptor.clone();
            wrong.database_id = "f".repeat(32);
            assert!(LocalOutbox::open(&wrong, source.clone(), cipher, None).is_err());
            let mut reopened =
                LocalOutbox::open(&descriptor, source.clone(), cipher, None).unwrap();
            assert_eq!(reopened.statistics().unwrap().buffered_counts, 1);
            assert!(reopened.freeze().unwrap());
            assert_eq!(reopened.statistics().unwrap().allocated, 1);
            assert!(!reopened.freeze().unwrap());
            drop(reopened);
            assert!(LocalOutbox::create(
                &path,
                source,
                cipher,
                LocalOutbox::default_limits(),
                None
            )
            .is_err());
        }
    }

    #[test]
    fn interrupted_write_is_bounded_and_never_adopted() {
        let root = tempfile::tempdir().unwrap();
        let source = Identity::test_cluster("local-interrupt", &[1]).remove(0);
        let (mut outbox, descriptor) = LocalOutbox::create(
            &root.path().join("local"),
            source.clone(),
            StorageCipher::default(),
            LocalOutbox::default_limits(),
            None,
        )
        .unwrap();
        let temporary = descriptor.directory.join("denials.pending");
        std::fs::write(&temporary, b"interrupted").unwrap();
        assert!(outbox.ingest(&batch('a')).is_err());
        assert_eq!(std::fs::read(&temporary).unwrap(), b"interrupted");
        assert_eq!(outbox.statistics().unwrap().buffered_counts, 0);
        drop(outbox);
        assert!(LocalOutbox::open(&descriptor, source, StorageCipher::default(), None).is_err());
    }

    #[test]
    fn failed_flush_retains_batch_and_separates_new_counts() {
        let root = tempfile::tempdir().unwrap();
        let source = Identity::test_cluster("local-flush-retry", &[1]).remove(0);
        let (mut outbox, descriptor) = LocalOutbox::create(
            &root.path().join("local"),
            source,
            StorageCipher::default(),
            LocalOutbox::default_limits(),
            None,
        )
        .unwrap();
        let collector = Collector::default();
        collector.record(Plane::Operator, Kind::Authentication);
        let temporary = descriptor.directory.join("denials.pending");
        std::fs::write(&temporary, b"preserve").unwrap();
        let mut inflight = None;
        assert!(outbox.flush(&collector, &mut inflight).is_err());
        let first = inflight.clone().unwrap();
        collector.record(Plane::Customer, Kind::Authorization);
        assert!(outbox.flush(&collector, &mut inflight).is_err());
        assert_eq!(inflight.as_ref(), Some(&first));
        assert_eq!(collector.pending()[0].count, 1);
        std::fs::remove_file(temporary).unwrap();
        assert!(outbox.flush(&collector, &mut inflight).unwrap());
        assert!(inflight.is_none());
        assert_eq!(outbox.statistics().unwrap().buffered_counts, 1);
        assert!(outbox.flush(&collector, &mut inflight).unwrap());
        assert_eq!(outbox.statistics().unwrap().buffered_counts, 2);
        assert!(collector.pending().is_empty());
    }

    #[test]
    fn full_queue_coalesces_and_receipts_prune_only_frozen_event() {
        let root = tempfile::tempdir().unwrap();
        let recipient = crate::audit::Recipient::generate().unwrap().recipient;
        let source =
            Identity::test_cluster_with_recipient("denial-source", &[1], recipient.clone())
                .remove(0);
        let receiver =
            Identity::test_cluster_with_recipient("denial-receiver", &[9], recipient).remove(0);
        let mut archive = crate::audit_receiver::Receiver::create(
            &root.path().join("receiver.sqlite"),
            receiver.clone(),
            source.verifier().clone(),
            crate::audit_receiver::Limits {
                records: 100,
                envelope_bytes: 4 * 1024 * 1024,
            },
        )
        .unwrap();
        let database = archive.statistics().unwrap().database_id;
        let mut limits = LocalOutbox::default_limits();
        limits.max_pending_events = 1;
        let (mut outbox, descriptor) = LocalOutbox::create(
            &root.path().join("local"),
            source.clone(),
            StorageCipher::default(),
            limits,
            Some((receiver.verifier(), &database)),
        )
        .unwrap();
        outbox.ingest(&batch('a')).unwrap();
        assert!(outbox.freeze().unwrap());
        let (cursor, request) = outbox.pending().unwrap().unwrap();
        outbox.ingest(&batch('b')).unwrap();
        outbox.ingest(&batch('c')).unwrap();
        assert!(!outbox.freeze().unwrap());
        assert_eq!(outbox.statistics().unwrap().buffered_counts, 2);
        assert_eq!(
            outbox
                .pending()
                .unwrap()
                .unwrap()
                .1
                .envelope
                .encode()
                .unwrap(),
            request.envelope.encode().unwrap()
        );
        let receipt = archive.receive(&request).unwrap();
        outbox
            .acknowledge(receiver.verifier(), &cursor, &request, &receipt)
            .unwrap();
        assert!(outbox
            .acknowledge(receiver.verifier(), &cursor, &request, &receipt)
            .is_err());
        assert_eq!(outbox.statistics().unwrap().buffered_counts, 2);
        assert!(outbox.freeze().unwrap());
        let (cursor, request) = outbox.pending().unwrap().unwrap();
        let receipt = archive.receive(&request).unwrap();
        outbox
            .acknowledge(receiver.verifier(), &cursor, &request, &receipt)
            .unwrap();
        drop(outbox);
        let mut outbox = LocalOutbox::open(
            &descriptor,
            source,
            StorageCipher::default(),
            Some((receiver.verifier(), &database)),
        )
        .unwrap();
        let statistics = outbox.statistics().unwrap();
        assert_eq!(
            (
                statistics.allocated,
                statistics.acknowledged,
                statistics.pending_events
            ),
            (2, 2, 0)
        );
    }

    #[test]
    fn state_tamper_and_deletion_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let source = Identity::test_cluster("local-tamper", &[1]).remove(0);
        let (mut outbox, _) = LocalOutbox::create(
            &root.path().join("local"),
            source,
            StorageCipher::default(),
            LocalOutbox::default_limits(),
            None,
        )
        .unwrap();
        outbox.ingest(&batch('a')).unwrap();
        let mut document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&outbox.path).unwrap()).unwrap();
        document["content"]["pending"]["counts"][0]["count"] = 9.into();
        std::fs::write(&outbox.path, serde_json::to_vec(&document).unwrap()).unwrap();
        assert!(outbox.statistics().is_err());
        std::fs::remove_file(&outbox.path).unwrap();
        assert!(outbox.ingest(&batch('b')).is_err());
    }
}
