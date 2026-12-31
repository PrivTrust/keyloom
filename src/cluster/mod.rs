//! Integrated storage: durable Raft log, deterministic SQLite state machine and
//! mutually authenticated peer transport. Explicitly provisioned voters and
//! separately authorized, quarantined learners.
mod application_lease;
mod audit_rpc;
pub mod authority;
pub(crate) mod backup;
mod cluster_unlock;
pub(crate) mod customer_forward;
pub(crate) mod managed;
pub use authority::enrollment::application::installation::recovery::activation::snapshot::publication::service::activation as service_activation;
pub(crate) mod database;
mod hard_state;
pub(crate) mod key_preparation;
pub(crate) mod membership;
mod membership_fence;
pub(crate) mod peer_authority;
pub mod provisioning;
pub mod quarantined;
pub use membership::planning as membership_planning;
pub use membership_fence::Accepted as MembershipAccepted;
pub(crate) use membership_fence::{
    Position as MembershipPosition, Submission as MembershipSubmission,
};
mod readiness;
mod startup;
pub use readiness::LearnerReadiness;
mod storage;
mod transport;
use crate::crypto;
use raft::{
    eraftpb::{Entry, EntryType, Message},
    RawNode, StateRole,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{mpsc, Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::sync::mpsc as channel;

pub type Result<T> = std::result::Result<T, &'static str>;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub id: u64,
    pub address: String,
    pub server_name: String,
    pub certificate_sha384: String,
    #[serde(default)]
    pub additional_certificate_sha384: Vec<String>,
}
impl Peer {
    pub(super) fn accepts(&self, fingerprint: &str) -> bool {
        self.certificate_sha384 == fingerprint
            || self
                .additional_certificate_sha384
                .iter()
                .any(|p| p == fingerprint)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub cluster_id: String,
    pub node_id: u64,
    pub listen: std::net::SocketAddr,
    pub directory: PathBuf,
    pub certificate_file: PathBuf,
    pub private_key_file: PathBuf,
    pub ca_file: PathBuf,
    pub peers: Vec<Peer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<authority::Pin>,
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        if !matches!(self.peers.len(), 3 | 5) {
            return Err("invalid Raft cluster configuration");
        }
        self.validate_shape()
    }
    /// Shape validation is not admission: callers must verify committed authority.
    pub(super) fn validate_effective(
        &self,
        configuration: &membership::Configuration,
    ) -> Result<()> {
        self.validate_shape()?;
        let roles = configuration.to_raft();
        if !matches!(roles.voters.len(), 3 | 5)
            || (!roles.voters_outgoing.is_empty() && !matches!(roles.voters_outgoing.len(), 3 | 5))
        {
            return Err("unsupported effective Raft voter configuration");
        }
        let members = roles
            .voters
            .into_iter()
            .chain(roles.voters_outgoing)
            .chain(roles.learners)
            .chain(roles.learners_next)
            .collect::<std::collections::BTreeSet<_>>();
        if members != self.peers.iter().map(|peer| peer.id).collect() {
            return Err("effective Raft descriptors differ from applied roles");
        }
        Ok(())
    }
    fn validate_shape(&self) -> Result<()> {
        if let Some(pin) = &self.authority {
            pin.validate()?;
        }
        if !crate::profile::identifier(&self.cluster_id)
            || self.node_id == 0
            || self.peers.is_empty()
            || self.peers.len() > 16
            || !self.directory.is_absolute()
            || self.listen.port() == 0
        {
            return Err("invalid Raft cluster configuration");
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut addresses = std::collections::BTreeSet::new();
        let mut certificates = std::collections::BTreeSet::new();
        for peer in &self.peers {
            if peer.id == 0
                || !ids.insert(peer.id)
                || peer.address.is_empty()
                || peer.address.len() > 512
                || !addresses.insert(peer.address.clone())
                || peer.server_name.is_empty()
                || peer.server_name.len() > 253
                || peer.additional_certificate_sha384.len() > 2
            {
                return Err("invalid or duplicate Raft peer");
            }
            for pin in
                std::iter::once(&peer.certificate_sha384).chain(&peer.additional_certificate_sha384)
            {
                if pin.len() != 96
                    || !pin
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    || !certificates.insert(pin.clone())
                {
                    return Err("invalid or duplicate Raft certificate pin");
                }
            }
        }
        if !ids.contains(&self.node_id) {
            return Err("local node is not a configured Raft member");
        }
        Ok(())
    }
    pub fn manifest_with_trust(
        &self,
        policy: &str,
        trust: &crate::integrity::Trust,
        recipient_id: &str,
    ) -> Result<String> {
        let (peers, founding) = self.manifest_basis()?;
        self.encode_manifest(
            &format!(
                "{policy}\nintegrity:{}\naudit-recipient:{recipient_id}",
                founding.as_deref().unwrap_or(trust.trust_digest())
            ),
            peers,
        )
    }
    pub fn manifest(&self, policy: &str) -> Result<String> {
        let (peers, _) = self.manifest_basis()?;
        self.encode_manifest(policy, peers)
    }
    fn manifest_basis(&self) -> Result<(Vec<u64>, Option<String>)> {
        if let Some(pin) = &self.authority {
            let root = authority::FoundingRoot::load(&pin.document_file, &pin.root_sha384)?;
            let summary = root.summary()?;
            if summary.cluster_id != self.cluster_id {
                return Err("Raft manifest founding scope mismatch");
            }
            return Ok((
                summary.voters,
                Some(crate::identity::fingerprint(&root.encode_trust()?)),
            ));
        }
        let mut peers = self.peers.iter().map(|p| p.id).collect::<Vec<_>>();
        peers.sort();
        Ok((peers, None))
    }
    fn encode_manifest(&self, policy: &str, peers: Vec<u64>) -> Result<String> {
        Ok(crate::identity::fingerprint(
            &serde_json::to_vec(&(
                35,
                "keyloom:authorization-generation:v1",
                "keyloom:component-admission:v1",
                "keyloom:peer-audit:v2",
                "keyloom:local-observations:v2",
                "keyloom:key-maintenance-intent:v1",
                "keyloom:peer-storage-preparation:v2",
                "keyloom:standby-adoption:v1",
                "keyloom:storage-preparation-control:v2",
                "keyloom:maintenance-receipt-history:v1",
                (
                    "keyloom:applied-membership:v1",
                    "keyloom:founding-authority:v1",
                    "keyloom:membership-view:v2",
                    "keyloom:membership-chain:v1",
                    "keyloom:membership-application:v1",
                    "keyloom:membership-peer-rpc-grants:v1",
                    "keyloom:historical-maintenance:v1",
                    "keyloom:current-membership-observation:v1",
                    "keyloom:root-aware-opening:v1",
                    "keyloom:effective-transport-opening:v1",
                    "keyloom:application-owner-binding:v1",
                    "keyloom:learner-instance:v1",
                    "keyloom:snapshot-enrollment:v2",
                    "keyloom:learner-activation:v1",
                    "keyloom:learner-service-admission:v1",
                    (
                        "keyloom:raft-hard-state:v1",
                        "keyloom:service-activation:v1",
                        "keyloom:live-learner-admission:v1",
                        "keyloom:operator-learner-provisioning:v1",
                        "keyloom:managed-enrolled-runtime:v1",
                        "keyloom:learner-readiness:v1",
                        "keyloom:membership-promotion-readiness:v1",
                        "keyloom:cluster-member-revocation:v1",
                        self.authority.as_ref().map(|pin| &pin.root_sha384),
                    ),
                ),
                &self.cluster_id,
                policy,
                peers,
                crate::state::FORMAT,
                crate::schema::layout_digest()?,
            ))
            .map_err(|_| "invalid Raft manifest")?,
        ))
    }
}
/// Validate configured key/certificate pairs without starting Raft transport.
pub(crate) fn verify_local_transport_credentials(config: &Config) -> Result<()> {
    config.validate()?;
    transport::Tls::load(config).map(|_| ())
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct Status {
    pub node_id: u64,
    pub leader_id: Option<u64>,
    pub term: u64,
    pub commit_index: u64,
    pub applied_index: u64,
    pub is_leader: bool,
    pub faulted: bool,
    pub key_ready: bool,
    pub integrity_key_id: String,
    pub integrity_trust_sha384: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Command {
    Barrier,
    Sql {
        version: i64,
        statements: Vec<String>,
        transition: Box<crate::state::Transition>,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proposal {
    id: [u8; 16],
    command: Command,
    proof: Option<crate::integrity::Proof>,
}
impl Proposal {
    fn message(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(self.id, &self.command)).map_err(|_| "invalid Raft mutation frame")
    }
    #[cfg(test)]
    fn signed(
        id: [u8; 16],
        command: Command,
        identity: &crate::integrity::Identity,
    ) -> Result<Self> {
        Self::signed_with(id, command, identity, identity.verifier())
    }
    fn signed_with(
        id: [u8; 16],
        command: Command,
        identity: &crate::integrity::Identity,
        trust: &crate::integrity::Trust,
    ) -> Result<Self> {
        let mut proposal = Self {
            id,
            command,
            proof: None,
        };
        if let Command::Sql { version, .. } = &proposal.command {
            let version = u64::try_from(*version).map_err(|_| "invalid Raft mutation version")?;
            proposal.proof = Some(identity.sign_current_with(
                trust,
                crate::integrity::Purpose::ReplicatedMutation,
                version,
                &proposal.message()?,
            )?);
        }
        Ok(proposal)
    }
    fn verify(&self, identity: &crate::integrity::Trust, current: bool) -> Result<()> {
        match &self.command {
            Command::Barrier if self.proof.is_none() => Ok(()),
            Command::Sql {
                version,
                transition,
                ..
            } => {
                let verify = if current {
                    crate::integrity::Trust::verify_current
                } else {
                    crate::integrity::Trust::verify
                };
                verify(
                    identity,
                    crate::integrity::Purpose::ReplicatedMutation,
                    u64::try_from(*version).map_err(|_| "invalid Raft mutation version")?,
                    &self.message()?,
                    self.proof
                        .as_ref()
                        .ok_or("unsigned Raft mutation rejected")?,
                )?;
                transition.authenticate(identity, current)
            }
            _ => Err("invalid Raft proposal proof"),
        }
    }
}
pub(crate) enum Event {
    MembershipFence(membership_fence::Action),
    MembershipOutcome {
        operation_id: String,
        reply: mpsc::SyncSender<Result<Option<authority::application::Receipt>>>,
    },
    Message(
        Box<Message>,
        u32,
        tokio::sync::OwnedSemaphorePermit,
        Arc<peer_authority::View>,
    ),
    Write {
        proposal: Box<Proposal>,
        leader_only: bool,
        reply: mpsc::SyncSender<Result<()>>,
    },
    TransportStatus {
        to: u64,
        snapshot: bool,
        success: bool,
    },
    #[cfg(test)]
    Partition(Vec<u64>, mpsc::SyncSender<()>),
    #[cfg(test)]
    ForceSnapshot(mpsc::SyncSender<Result<()>>),
    #[cfg(test)]
    RefreshPeerAuthority(mpsc::SyncSender<Result<()>>),
    Stop,
}
pub struct Node {
    authority: authority::runtime::Expected,
    manifest: String,
    stop: Arc<AtomicBool>,
    integrity: Arc<crate::integrity::Identity>,
    events: channel::Sender<Event>,
    status: Arc<Mutex<Status>>,
    key_version: Arc<AtomicU32>,
    applied: tokio::sync::watch::Sender<u64>,
    audit: Arc<audit_rpc::Endpoint>,
    key_preparation: Arc<key_preparation::Endpoint>,
    denials: Arc<crate::denial_audit::Collector>,
    application: Arc<OnceLock<storage::ApplicationView>>,
    application_lease: Arc<application_lease::Slot>,
    runtime_permit: Option<Arc<service_activation::receipt::RuntimePermit>>,
    readiness: OnceLock<readiness::Client>,
    customer: OnceLock<customer_forward::Client>,
}
impl Node {
    pub fn online_membership_actions(&self) -> &'static [&'static str] {
        if self.authority.root_pin().is_ok() {
            membership::planning::ONLINE_ACTIONS
        } else {
            &[]
        }
    }
    pub(crate) fn require_application_root(
        &self,
        root: &crate::admission::ApplicationRoot,
    ) -> Result<()> {
        if self.stop.load(Ordering::Acquire) || self.status().faulted {
            return Err("Raft application owner unavailable");
        }
        self.application
            .get()
            .ok_or("Raft application owner unavailable")?
            .require_root(root)?;
        self.application_lease.require_root(root)?;
        if self.stop.load(Ordering::Acquire) || self.status().faulted {
            return Err("Raft application owner unavailable");
        }
        Ok(())
    }
    pub(crate) fn retain_application_lease(
        &self,
        root: &crate::admission::ApplicationRoot,
        anchor: &std::fs::File,
    ) -> Result<()> {
        self.require_application_root(root)?;
        self.application_lease.retain(root, anchor)
    }
    pub(crate) fn require_enrolled_attachment(
        &self,
        root: &crate::admission::ApplicationRoot,
        file: &std::fs::File,
    ) -> Result<()> {
        self.runtime_permit
            .as_ref()
            .ok_or("enrolled runtime permit required")?
            .require_attachment(root, file)
    }
    pub(crate) fn require_runtime_read(&self, db: &rusqlite::Connection) -> Result<()> {
        if let Some(permit) = &self.runtime_permit {
            permit.check_read(db)?;
            self.key_preparation
                .observe_authority()?
                .require_application(db)?;
        }
        Ok(())
    }
    pub(crate) fn activate_enrolled_runtime(&self) -> Result<()> {
        let permit = self
            .runtime_permit
            .as_ref()
            .ok_or("enrolled runtime permit required")?;
        permit.activate(self)
    }
    pub(crate) fn peer_rpc_capture(&self, peer: u64) -> Result<peer_authority::Capture> {
        if self.stop.load(Ordering::Acquire) || self.status().faulted {
            return Err("peer RPC owner unavailable");
        }
        self.application_lease.require_current()?;
        if let Some(permit) = &self.runtime_permit {
            permit.require_active()?;
        }
        self.key_preparation.capture_authority(peer)
    }
    pub(crate) fn application_verification(&self) -> Result<Arc<authority::runtime::Cached>> {
        if self.stop.load(Ordering::Acquire) || self.status().faulted {
            return Err("Raft application verification unavailable");
        }
        self.application_lease.require_current()?;
        if let Some(permit) = &self.runtime_permit {
            permit.check_files()?;
        }
        let verification = self
            .application
            .get()
            .ok_or("Raft application owner unavailable")?
            .verification(std::time::Instant::now() + Duration::from_secs(2))?;
        self.application_lease.require_current()?;
        Ok(verification)
    }
    /// Read a verified local durable membership receipt through the live owner.
    /// This is not a majority read: absence does not establish rollback or
    /// cluster-wide absence. It neither authorizes nor proposes a change.
    pub fn local_membership_outcome(
        &self,
        operation_id: &str,
    ) -> Result<Option<authority::application::Receipt>> {
        if operation_id.len() != 96
            || !operation_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("invalid membership operation ID");
        }
        if self.stop.load(Ordering::Acquire) || self.status().faulted {
            return Err("Raft membership outcome unavailable");
        }
        let (reply, done) = mpsc::sync_channel(1);
        self.events
            .try_send(Event::MembershipOutcome {
                operation_id: operation_id.into(),
                reply,
            })
            .map_err(|_| "Raft membership outcome unavailable")?;
        done.recv_timeout(Duration::from_secs(5))
            .map_err(|_| "Raft membership outcome unavailable")?
    }
    pub(crate) fn membership_approval_context(
        &self,
        db: &rusqlite::Connection,
        candidate: &authority::successor::Candidate,
        epoch: u64,
    ) -> Result<authority::approvals::Context> {
        let capture = self.peer_rpc_capture(self.integrity.node_id())?;
        capture.require_application(db)?;
        // Enrolled nodes can have a standalone trust file containing only their
        // own key. The verified owner publication supplies the current roster.
        self.authority.persisted(db, &capture.view.trust, None)?;
        let context = authority::application::approval_context(
            db,
            self.authority.root_pin()?,
            candidate,
            epoch,
        )?;
        capture.require_application(db)?;
        Ok(context)
    }
    pub(crate) fn membership_chain(
        &self,
        db: &rusqlite::Connection,
    ) -> Result<provisioning::ChainReply> {
        let capture = self.peer_rpc_capture(self.integrity.node_id())?;
        capture.require_application(db)?;
        let chain = self
            .authority
            .persisted(db, &capture.view.trust, None)?
            .chain
            .ok_or("provisioning requires rooted membership")?;
        let result = provisioning::ChainReply::new(chain, &self.manifest)?;
        capture.require_application(db)?;
        Ok(result)
    }
    pub(crate) fn membership_status(
        &self,
        db: &rusqlite::Connection,
    ) -> Result<authority::MembershipStatus> {
        if self.stop.load(Ordering::Acquire) || self.status().faulted {
            return Err("Raft membership observation unavailable");
        }
        let observation = self.key_preparation.observe_authority()?;
        self.authority
            .membership_status(db, &observation.view.trust, &observation)
    }
    pub(crate) fn application_observation(
        &self,
        db: &rusqlite::Connection,
    ) -> Result<peer_authority::Observation> {
        if self.stop.load(Ordering::Acquire) || self.status().faulted {
            return Err("Raft local observation unavailable");
        }
        self.application_lease.require_current()?;
        let observation = self.key_preparation.observe_authority()?;
        observation.require_application(db)?;
        Ok(observation)
    }

    pub(crate) fn observe_storage_targets(
        &self,
        intent: &crate::key_lifecycle::Intent,
        action: crate::key_lifecycle::PreparationAction,
        revalidate: &(impl Fn() -> bool + Sync),
    ) -> Result<Vec<crate::key_lifecycle::TargetObservation>> {
        if self.stop.load(Ordering::Acquire) {
            return Err("Raft admission unavailable");
        }
        self.key_preparation
            .observe_targets(intent, action, revalidate)
    }
    pub(crate) fn with_application_view<T>(
        &self,
        deadline: std::time::Instant,
        inspect: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if self.stop.load(Ordering::Acquire) || self.status().faulted {
            return Err("Raft application observation unavailable");
        }
        self.application
            .get()
            .ok_or("Raft application owner unavailable")?
            .observe(deadline, || {
                self.application_lease.require_current()?;
                if let Some(permit) = &self.runtime_permit {
                    permit.check_files()?;
                }
                let value = inspect()?;
                self.application_lease.require_current()?;
                Ok(value)
            })
    }
    pub(crate) fn prepare_targets(
        &self,
        transfer: &crate::store::AuthorizedTransfer,
        revalidate: &(impl Fn() -> bool + Sync),
    ) -> Result<Vec<key_preparation::Observation>> {
        if self.stop.load(Ordering::Acquire) {
            return Err("Raft admission unavailable");
        }
        self.key_preparation.distribute(transfer, revalidate)
    }
    pub(crate) fn custody_open(&self) -> bool {
        self.key_preparation.is_open()
    }
    pub(crate) fn manifest(&self) -> &str {
        &self.manifest
    }
    pub(crate) fn shares_denials(&self, collector: &Arc<crate::denial_audit::Collector>) -> bool {
        Arc::ptr_eq(&self.denials, collector)
    }

    pub(crate) fn attach_audit_database(
        &self,
        db: std::sync::Weak<Mutex<database::Database>>,
        cipher: crate::envelope::StorageCipher,
    ) -> Result<()> {
        self.audit.attach(db, cipher)
    }
    pub(crate) fn forward_audit(&self, event: &serde_json::Value) -> Result<()> {
        self.audit.forward(event)
    }
    pub(crate) fn attach_key_custody(
        &self,
        custody: Arc<crate::store::standby::Custody>,
    ) -> Result<()> {
        self.key_preparation.attach(custody)
    }

    pub(crate) fn set_key_version(&self, version: u32) {
        self.key_version.store(version, Ordering::Release);
    }
    pub fn status(&self) -> Status {
        self.status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    pub(crate) fn write(&self, command: Command, leader_only: bool) -> Result<()> {
        let _timing = crate::telemetry::SlowStage::new("cluster_write");
        if self.stop.load(Ordering::Acquire) {
            return Err("Raft admission unavailable");
        }
        let (reply, result) = mpsc::sync_channel(1);
        let verification = self.application_verification()?;
        let proposal = Proposal::signed_with(
            crypto::random::<16>()?,
            command,
            &self.integrity,
            &verification.trust,
        )?;
        self.events
            .try_send(Event::Write {
                proposal: Box::new(proposal),
                leader_only,
                reply,
            })
            .map_err(|_| "Raft admission unavailable")?;
        result
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "Raft commit outcome unknown")?
    }
    pub fn barrier(&self, leader_only: bool) -> Result<()> {
        self.write(Command::Barrier, leader_only)
    }
    #[cfg(test)]
    fn force_snapshot_for_test(&self) {
        let (reply, done) = mpsc::sync_channel(1);
        self.events.try_send(Event::ForceSnapshot(reply)).unwrap();
        done.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
    }
    #[cfg(test)]
    fn partition(&self, blocked: Vec<u64>) {
        let (reply, done) = mpsc::sync_channel(1);
        self.events
            .try_send(Event::Partition(blocked, reply))
            .unwrap();
        done.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Release);
        self.key_preparation.invalidate();
        let _ = self.events.try_send(Event::Stop);
    }
    pub fn start(
        config: Config,
        database: PathBuf,
        policy: &str,
        bootstrap: bool,
        integrity: Arc<crate::integrity::Identity>,
        denials: Arc<crate::denial_audit::Collector>,
    ) -> Result<Arc<Self>> {
        Self::start_inner(
            config,
            database,
            policy,
            bootstrap,
            integrity,
            denials,
            (None, None),
        )
    }
    pub fn start_rooted(
        config: Config,
        database: PathBuf,
        policy: &str,
        bootstrap: bool,
        integrity: Arc<crate::integrity::Identity>,
        denials: Arc<crate::denial_audit::Collector>,
        identity_policy_sha384: &str,
    ) -> Result<Arc<Self>> {
        let load = if bootstrap {
            authority::runtime::Runtime::load
        } else {
            authority::runtime::Runtime::load_existing
        };
        let root = Arc::new(load(&config, integrity.verifier(), identity_policy_sha384)?);
        let config = root.resolve(config)?;
        Self::start_inner(
            config,
            database,
            policy,
            bootstrap,
            integrity,
            denials,
            (None, Some(root)),
        )
    }
    #[cfg(any(test, feature = "test-faults"))]
    pub fn start_with_listener(
        config: Config,
        database: PathBuf,
        policy: &str,
        bootstrap: bool,
        integrity: Arc<crate::integrity::Identity>,
        denials: Arc<crate::denial_audit::Collector>,
        listener: std::net::TcpListener,
    ) -> Result<Arc<Self>> {
        Self::start_inner(
            config,
            database,
            policy,
            bootstrap,
            integrity,
            denials,
            (Some(listener), None),
        )
    }
    #[cfg(test)]
    fn start_rooted_with_listener(
        config: Config,
        database: PathBuf,
        policies: (&str, &str),
        bootstrap: bool,
        integrity: Arc<crate::integrity::Identity>,
        denials: Arc<crate::denial_audit::Collector>,
        listener: std::net::TcpListener,
    ) -> Result<Arc<Self>> {
        let load = if bootstrap {
            authority::runtime::Runtime::load
        } else {
            authority::runtime::Runtime::load_existing
        };
        let root = Arc::new(load(&config, integrity.verifier(), policies.1)?);
        let config = root.resolve(config)?;
        Self::start_inner(
            config,
            database,
            policies.0,
            bootstrap,
            integrity,
            denials,
            (Some(listener), Some(root)),
        )
    }
    fn start_inner(
        config: Config,
        database: PathBuf,
        policy: &str,
        bootstrap: bool,
        integrity: Arc<crate::integrity::Identity>,
        denials: Arc<crate::denial_audit::Collector>,
        options: (
            Option<std::net::TcpListener>,
            Option<Arc<authority::runtime::Runtime>>,
        ),
    ) -> Result<Arc<Self>> {
        let (listener, root) = options;
        if config.authority.is_some() && root.is_none() {
            return Err("rooted startup requires the loaded identity policy");
        }
        config.validate()?;
        if integrity.scope() != config.cluster_id
            || integrity.node_id() != config.node_id
            || (root.is_none()
                && integrity.node_ids() != config.peers.iter().map(|p| p.id).collect())
        {
            return Err("Raft machine identity or trust roster mismatch");
        }
        let manifest = config.manifest_with_trust(
            policy,
            integrity.verifier(),
            integrity.audit_recipient().id(),
        )?;
        let opening_config = config.clone();
        let opening_manifest = manifest.clone();
        let opening_identity = integrity.clone();
        Self::launch(
            config,
            manifest,
            integrity,
            denials,
            Launch {
                listener,
                application_lease: Arc::new(application_lease::Slot::default()),
                runtime: None,
            },
            move |control| {
                storage::Persistent::open_checked(
                    &opening_config,
                    &database,
                    &opening_manifest,
                    bootstrap,
                    opening_identity,
                    root.as_deref(),
                    || control.check(),
                )
            },
        )
    }
    fn launch(
        config: Config,
        manifest: String,
        integrity: Arc<crate::integrity::Identity>,
        denials: Arc<crate::denial_audit::Collector>,
        launch: Launch,
        load: impl FnOnce(&startup::Control) -> Result<storage::Persistent> + Send + 'static,
    ) -> Result<Arc<Self>> {
        let Launch {
            listener,
            application_lease,
            runtime: runtime_permit,
        } = launch;
        let (events, receiver) = channel::channel(256);
        let status = Arc::new(Mutex::new(Status {
            node_id: config.node_id,
            integrity_key_id: integrity.key_id().into(),
            integrity_trust_sha384: integrity.trust_digest().into(),
            ..Default::default()
        }));
        let key_version = Arc::new(AtomicU32::new(0));
        let (applied, _) = tokio::sync::watch::channel(0);
        let audit = Arc::new(audit_rpc::Endpoint::new(
            integrity.clone(),
            status.clone(),
            denials.clone(),
        ));
        let key_preparation = Arc::new(key_preparation::Endpoint::new(
            integrity.clone(),
            denials.clone(),
        ));
        let node = Arc::new(Self {
            authority: authority::runtime::Expected::new(&config),
            manifest: manifest.clone(),
            stop: Arc::new(AtomicBool::new(false)),
            integrity: integrity.clone(),
            events: events.clone(),
            status: status.clone(),
            key_version: key_version.clone(),
            applied: applied.clone(),
            audit: audit.clone(),
            key_preparation: key_preparation.clone(),
            denials,
            application: Arc::new(OnceLock::new()),
            application_lease,
            runtime_permit: runtime_permit.clone(),
            readiness: OnceLock::new(),
            customer: OnceLock::new(),
        });
        let stop = node.stop.clone();
        let readiness = Arc::downgrade(&node);
        let application = node.application.clone();
        let application_lease = node.application_lease.clone();
        let control = startup::Control::new(stop.clone(), startup::BUDGET);
        let (started, ready) = startup::handshake(control.clone());
        std::thread::Builder::new()
            .name("keyloom-raft".into())
            .spawn(move || {
                let _admission_guard = application_lease.guard(status.clone());
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(_) => {
                        ready.fail("Raft runtime unavailable");
                        return;
                    }
                };
                runtime.block_on(async move {
                    struct PreparationGuard(Arc<key_preparation::Endpoint>);
                    impl Drop for PreparationGuard {
                        fn drop(&mut self) {
                            self.0.invalidate();
                        }
                    }
                    let _preparation_guard = PreparationGuard(key_preparation.clone());
                    let prepared = (|| {
                        control.stage(startup::Stage::Storage)?;
                        let verification = std::time::Instant::now();
                        let store = load(&control)?;
                        if let Some(permit) = &runtime_permit {
                            permit.check_start()?;
                        }
                        application
                            .set(store.application_view())
                            .map_err(|_| "Raft application owner already attached")?;
                        control.storage_verified(verification.elapsed());
                        control.stage(startup::Stage::Raft)?;
                        let logger = slog::Logger::root(slog::Discard, slog::o!());
                        let cfg = raft::Config {
                            id: config.node_id,
                            election_tick: 20,
                            heartbeat_tick: 4,
                            check_quorum: true,
                            pre_vote: true,
                            applied: store.applied(),
                            max_size_per_msg: 1024 * 1024,
                            max_inflight_msgs: 32,
                            max_uncommitted_size: 16 * 1024 * 1024,
                            ..Default::default()
                        };
                        let raw = RawNode::new(&cfg, store.clone(), &logger)
                            .map_err(|_| "Raft initialization failed")?;
                        control.stage(startup::Stage::Tls)?;
                        let config = store.transport_config(config.clone())?;
                        store.reconcile_peer_authority(&raw.raft.prs().conf().to_conf_state())?;
                        let tls = transport::Tls::load(&config)?;
                        Ok((store, raw, tls, config))
                    })();
                    let (store, raw, tls, config) = match prepared {
                        Ok(v) => v,
                        Err(e) => {
                            ready.fail(e);
                            return;
                        }
                    };
                    if let Err(error) = control.stage(startup::Stage::Network) {
                        ready.fail(error);
                        return;
                    }
                    let network = match transport::Network::start(
                        config.clone(),
                        manifest,
                        tls,
                        events,
                        key_version.clone(),
                        listener,
                        transport::Controls {
                            authority: store.peer_authority(),
                            audit,
                            key_preparation,
                            readiness: Some(readiness),
                        },
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(e) => {
                            ready.fail(e);
                            return;
                        }
                    };
                    if ready.prepared().await.is_err() {
                        return;
                    }
                    let outcome = run(
                        raw,
                        store,
                        receiver,
                        &network,
                        status.clone(),
                        Signals {
                            key_version: key_version.clone(),
                            applied,
                            stop: stop.clone(),
                            quarantine: None,
                            application_lease: Some(application_lease),
                            runtime: runtime_permit,
                        },
                        integrity,
                    )
                    .await;
                    // Close request admission before runtime teardown; retain
                    // the worker's file lease until that teardown has finished.
                    stop.store(true, Ordering::Release);
                    key_version.store(0, Ordering::Release);
                    {
                        let mut terminal = status.lock().unwrap_or_else(|p| p.into_inner());
                        terminal.key_ready = false;
                        terminal.is_leader = false;
                    }
                    if outcome.is_err() {
                        eprintln!("Raft worker stopped; storage admission closed");
                    }
                });
            })
            .map_err(|_| "Raft worker unavailable")?;
        started.wait()?;
        Ok(node)
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        self.shutdown();
    }
}
struct Launch {
    listener: Option<std::net::TcpListener>,
    application_lease: Arc<application_lease::Slot>,
    runtime: Option<Arc<service_activation::receipt::RuntimePermit>>,
}
struct Signals {
    key_version: Arc<AtomicU32>,
    applied: tokio::sync::watch::Sender<u64>,
    stop: Arc<AtomicBool>,
    quarantine: Option<Arc<quarantined::Certificate>>,
    application_lease: Option<Arc<application_lease::Slot>>,
    runtime: Option<Arc<service_activation::receipt::RuntimePermit>>,
}
async fn run(
    mut raw: RawNode<storage::Persistent>,
    store: storage::Persistent,
    mut events: channel::Receiver<Event>,
    network: &transport::Network,
    status: Arc<Mutex<Status>>,
    signals: Signals,
    integrity: Arc<crate::integrity::Identity>,
) -> Result<()> {
    let Signals {
        key_version: _key_version,
        applied: applied_notice,
        stop,
        quarantine,
        application_lease,
        runtime,
    } = signals;
    let mut pending: BTreeMap<[u8; 16], (std::time::Instant, mpsc::SyncSender<Result<()>>)> =
        BTreeMap::new();
    #[cfg(test)]
    let mut blocked = Vec::<u64>::new();
    let mut peer_ready: BTreeMap<u64, (u32, std::time::Instant)> = BTreeMap::new();
    let mut membership_fence = membership_fence::Owner::default();
    let mut timer = tokio::time::interval(Duration::from_millis(100));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        if let Some(lease) = &application_lease {
            lease.require_current()?;
        }
        if let Some(permit) = &runtime {
            permit.check_running()?;
        }
        if let Some(certificate) = &quarantine {
            quarantined::check(certificate, &store, &raw)?;
        }
        // Resolve a pending drain even when no new proposal arrives. Heartbeats
        // and replication continue while ordinary proposal admission is fenced.
        membership_fence.blocked(&raw, store.applied());
        tokio::select! {
            _=timer.tick()=>{raw.tick();},
            event=events.recv()=>match event {
                Some(Event::Message(message, version, _memory, authority))=>{
                    if network.admit_message(&authority, &message).is_err() {network.record_peer(crate::denial_audit::Kind::PeerIdentity);continue;}
                    #[cfg(test)]
                    if blocked.contains(&message.from) { continue; }
                    if check_message_kinds(&message).is_err() {network.record_peer(crate::denial_audit::Kind::PeerProtocol);continue;}
                    if quarantine.is_some() && message.get_msg_type()==raft::eraftpb::MessageType::MsgPropose {network.record_peer(crate::denial_audit::Kind::PeerProtocol);continue;}
                    if message.get_msg_type()==raft::eraftpb::MessageType::MsgPropose
                        && (message.entries.len()!=1 || message.entries.iter().any(|entry|decode_proposal(entry,&authority.trust,true).is_err())) {network.record_peer(crate::denial_audit::Kind::PeerIdentity);continue;}
                    if message.get_msg_type()==raft::eraftpb::MessageType::MsgPropose && membership_fence.blocked(&raw,store.applied()) {continue;}
                    if message.get_msg_type()==raft::eraftpb::MessageType::MsgSnapshot && message.term>=raw.raft.term {
                        match store.prepare_removal_snapshot(message.get_snapshot(),message.from,message.term,&authority) {
                            Ok(Some(snapshot))=>{
                                store.commit_removal_snapshot(snapshot)?;
                                return Err("local member removed by authenticated snapshot");
                            },
                            Ok(None)=>{},
                            Err(_)=>{network.record_peer(crate::denial_audit::Kind::PeerProtocol);continue;},
                        }
                    }
                    peer_ready.insert(message.from,(version,std::time::Instant::now()));
                    if raw.step(*message).is_err() {network.record_peer(crate::denial_audit::Kind::PeerProtocol);}
                },
                Some(Event::Write{proposal,leader_only,reply})=>{
                    if quarantine.is_some() {
                        let _=reply.send(Err("quarantined learner cannot propose writes"));
                    } else if membership_fence.blocked(&raw,store.applied()) {
                        let _=reply.send(Err("Raft membership writer fence active"));
                    } else if (leader_only && raw.raft.state!=StateRole::Leader) || raw.raft.leader_id==0 || pending.len()>=128 {
                        let _=reply.send(Err("not active Raft leader or no quorum"));
                    } else {
                        let id=proposal.id;
                        let verification=store.verification()?;
                        if proposal.verify(&verification.trust,true).is_err() {
                            let _=reply.send(Err("Raft proposal authorization changed"));
                        } else {
                        let data=serde_json::to_vec(&proposal).map_err(|_|"invalid Raft proposal")?;
                        if data.len()>transport::MAX_FRAME/2 {let _=reply.send(Err("Raft transaction too large"));}
                        else if raw.propose(Vec::new(),data).is_err() {let _=reply.send(Err("Raft proposal rejected"));}
                        else {pending.insert(id,(std::time::Instant::now(),reply));}
                        }
                    }
                },
                Some(Event::MembershipFence(action))=>membership_fence.handle(action,&mut raw,&store),
                Some(Event::MembershipOutcome{operation_id,reply})=> {
                    let _ = reply.send(store.configuration_outcome(&operation_id));
                },
                Some(Event::TransportStatus{to,snapshot,success})=>{
                    if !success { raw.report_unreachable(to); }
                    if snapshot { raw.report_snapshot(to, if success {raft::SnapshotStatus::Finish}else{raft::SnapshotStatus::Failure}); }
                },
                #[cfg(test)]
                Some(Event::ForceSnapshot(reply))=>{let _=reply.send(store.force_compaction_for_test());},
                #[cfg(test)]
                Some(Event::RefreshPeerAuthority(reply))=>{let _=reply.send(store.refresh_peer_authority_for_test(&raw.raft.prs().conf().to_conf_state()));},
                #[cfg(test)]
                Some(Event::Partition(peers,reply))=>{blocked=peers;let _=reply.send(());},
                Some(Event::Stop)|None=>break,
            }
        }
        while raw.has_ready() {
            let mut ready = raw.ready();
            if let Some(certificate) = &quarantine {
                quarantined::check(certificate, &store, &raw)?;
                if !ready.snapshot().is_empty() {
                    quarantined::require_learner(
                        ready.snapshot().get_metadata().get_conf_state(),
                        raw.raft.id,
                    )?;
                }
            }
            // Votes, log entries and snapshots reach durable storage BEFORE any
            // externally observable message or successful proposal completion.
            store.persist(&ready)?;
            if let Some(certificate) = &quarantine {
                quarantined::check(certificate, &store, &raw)?;
            }
            store.reconcile_peer_authority(&raw.raft.prs().conf().to_conf_state())?;
            for message in ready
                .take_messages()
                .into_iter()
                .chain(ready.take_persisted_messages())
            {
                network.send(message);
            }
            apply(
                &store,
                ready.take_committed_entries(),
                &mut pending,
                &mut raw,
            )?;
            let mut light = raw.advance(ready);
            if let Some(commit) = light.commit_index() {
                store.commit_to(commit)?;
            }
            for message in light.take_messages() {
                network.send(message);
            }
            apply(
                &store,
                light.take_committed_entries(),
                &mut pending,
                &mut raw,
            )?;
            raw.advance_apply();
            if let Some(certificate) = &quarantine {
                quarantined::check(certificate, &store, &raw)?;
            }
            store.compact()?;
        }
        let active = store.key_version()?;
        let key_ready =
            quarantine.is_none() && active > 0 && network.effective_key_version() == active;
        if raw.raft.state == StateRole::Leader
            && !key_ready
            && active > 0
            && raw.raft.lead_transferee.is_none()
        {
            let configuration = raw.raft.prs().conf().to_conf_state();
            if let Some((&id, _)) = peer_ready.iter().find(|(id, (version, seen))| {
                *version == active
                    && seen.elapsed() < Duration::from_secs(2)
                    && (configuration.voters.contains(id)
                        || configuration.voters_outgoing.contains(id))
            }) {
                raw.transfer_leader(id);
            }
        }
        let s = Status {
            node_id: raw.raft.id,
            leader_id: (raw.raft.leader_id != 0).then_some(raw.raft.leader_id),
            term: raw.raft.term,
            commit_index: raw.raft.raft_log.committed,
            applied_index: store.applied(),
            is_leader: raw.raft.state == StateRole::Leader,
            faulted: false,
            key_ready,
            integrity_key_id: integrity.key_id().into(),
            integrity_trust_sha384: integrity.trust_digest().into(),
        };
        applied_notice.send_if_modified(|previous| {
            if *previous != s.applied_index {
                *previous = s.applied_index;
                true
            } else {
                false
            }
        });
        *status.lock().unwrap_or_else(|p| p.into_inner()) = s;
        pending.retain(|_, (started, reply)| {
            if started.elapsed() > Duration::from_secs(4) {
                let _ = reply.send(Err("Raft commit outcome unknown"));
                false
            } else {
                true
            }
        });
    }
    for (_, (_, reply)) in pending {
        let _ = reply.send(Err("Raft stopped"));
    }
    Ok(())
}
fn apply(
    store: &storage::Persistent,
    entries: Vec<Entry>,
    pending: &mut BTreeMap<[u8; 16], (std::time::Instant, mpsc::SyncSender<Result<()>>)>,
    raw: &mut RawNode<storage::Persistent>,
) -> Result<()> {
    for entry in entries {
        if entry.entry_type != EntryType::EntryNormal as i32 {
            // The supported-action runtime guard remains a prerequisite. The
            // durable owner path does not itself authorize live peer changes.
            store.require_runtime_entry(&entry)?;
            let committed = store.apply_configuration(&entry)?;
            let change =
                <raft::eraftpb::ConfChangeV2 as prost::Message>::decode(entry.data.as_slice())
                    .map_err(|_| "invalid committed membership encoding")?;
            let actual = raw
                .apply_conf_change(&change)
                .map_err(|_| "committed Raft configuration reconciliation failed")?;
            if membership::Configuration::from_raft(&actual)?
                != membership::Configuration::from_raft(&committed.configuration())?
            {
                return Err("Raft result differs from committed authority");
            }
            store.publish_configuration(committed, &actual)?;
            store.require_live_membership()?;
            continue;
        }
        let verification = store.verification()?;
        let proposal = decode_proposal(&entry, &verification.trust, false)?;
        let outcome = store.apply(entry.index, proposal.as_ref().map(|p| &p.command))?;
        if let Some(proposal) = proposal {
            if let Some((_, reply)) = pending.remove(&proposal.id) {
                let _ = reply.send(outcome);
            }
        }
    }
    Ok(())
}

fn decode_proposal(
    entry: &Entry,
    identity: &crate::integrity::Trust,
    current: bool,
) -> Result<Option<Proposal>> {
    if entry.entry_type != EntryType::EntryNormal as i32 {
        return Err("dynamic Raft membership is not enabled");
    }
    if entry.data.is_empty() {
        return Ok(None);
    }
    let proposal: Proposal =
        serde_json::from_slice(&entry.data).map_err(|_| "invalid committed Raft command")?;
    proposal.verify(identity, current)?;
    Ok(Some(proposal))
}
/// Generated enum getters assume recognized values. Validate untrusted integer
/// discriminants before the consensus library or its wrappers can inspect them.
fn check_message_kinds(message: &Message) -> Result<()> {
    if raft::eraftpb::MessageType::from_i32(message.msg_type).is_none()
        || message.entries.iter().any(|entry| {
            entry.entry_type != EntryType::EntryNormal as i32
                && entry.entry_type != EntryType::EntryConfChangeV2 as i32
        })
    {
        return Err("unsupported Raft message or entry kind");
    }
    Ok(())
}

/// A committed barrier makes the local replica current before authentication or
/// crypto. Explicit read handlers and local operator ceremonies can synchronize
/// on followers; mutations and other customer operations require the leader.
pub(crate) async fn preflight(app: Arc<crate::api::App>, leader_only: bool) -> Result<()> {
    let Some(node) = app.store.cluster() else {
        return Ok(());
    };
    tokio::time::timeout(
        Duration::from_secs(6),
        tokio::task::spawn_blocking(move || {
            {
                let _timing = crate::telemetry::SlowStage::new("preflight_barrier");
                node.barrier(leader_only)?;
            }
            {
                let _timing = crate::telemetry::SlowStage::new("preflight_storage_sync");
                app.store.sync_cluster_state()?;
                app.store.cluster_majority_observed()?;
            }
            let _timing = crate::telemetry::SlowStage::new("preflight_identity_sync");
            app.identities.sync_cluster(&app.store)
        }),
    )
    .await
    .map_err(|_| "cluster admission timed out")?
    .map_err(|_| "cluster admission failed")?
}

#[cfg(test)]
mod tests;

pub fn start_monitor(app: &Arc<crate::api::App>) {
    let Some(node) = app.store.cluster() else {
        return;
    };
    let mut changes = node.applied.subscribe();
    let app = Arc::downgrade(app);
    tokio::spawn(async move {
        let mut reconcile = true;
        let mut custody_refresh = std::time::Instant::now() - Duration::from_secs(2);
        loop {
            let Some(current) = app.upgrade() else {
                break;
            };
            let faulted = current
                .store
                .cluster()
                .is_some_and(|node| node.status().faulted);
            if faulted {
                current.store.begin_fault();
            }
            if !faulted && custody_refresh.elapsed() >= Duration::from_secs(2) {
                node.reconcile_custody(current.clone()).await;
                custody_refresh = std::time::Instant::now();
            }
            let terminal = tokio::task::spawn_blocking(move || {
                if faulted {
                    let _drain = current
                        .operation_lock
                        .write()
                        .unwrap_or_else(|p| p.into_inner());
                    current.store.finish_seal();
                    return true;
                }
                if reconcile {
                    let result = current
                        .store
                        .sync_cluster_state()
                        .and_then(|_| current.identities.sync_cluster_local(&current.store));
                    if result.is_err() {
                        eprintln!("replicated state reconciliation unavailable");
                    }
                }
                false
            })
            .await;
            if terminal.unwrap_or(false) {
                break;
            }
            // A stopped consensus worker may publish no further applied index.
            // Poll its terminal status without waiting forever on that index.
            tokio::select! {
                result=changes.changed()=>{if result.is_err(){break;} reconcile=true;},
                _=tokio::time::sleep(Duration::from_millis(250))=>{reconcile=false;},
            }
        }
    });
}

pub(crate) use storage::inspect_retained;
pub use storage::rollover::RaftPreservation;
pub(crate) use storage::rollover::RaftRollover;
pub(crate) use storage::rollover::RaftTransformation as ServiceRaftTransformation;
