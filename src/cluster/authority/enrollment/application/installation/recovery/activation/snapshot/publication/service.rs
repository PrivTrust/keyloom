//! Role-specific certificate and mutable-application checks. No service startup
//! or voting ownership is created by loading this read authority.
use super::*;
use crate::admission::ApplicationRoot;
use crate::cluster::{
    authority::{successor::Chain, FoundingRoot},
    Config,
};
use std::os::unix::fs::OpenOptionsExt;

pub mod activation;
pub mod opening;

pub struct Certificate {
    root: ApplicationRoot,
    pin: Pin,
    // Public certificate bytes, captured after independent pin verification.
    receipt: std::sync::Arc<[u8]>,
    anchor: Vec<u8>,
    minimum: Chain,
    minimum_head: crate::state::Head,
    minimum_index: u64,
    founding: Trust,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalRole {
    Learner,
    Voter,
}
/// Verified data/configuration only, never a runtime or key-custody permit.
pub struct Observation {
    applied_index: u64,
    membership_revision: u64,
    role: LocalRole,
    effective_config: Config,
    head: crate::state::Head,
    chain: Chain,
}
impl Observation {
    pub fn applied_index(&self) -> u64 {
        self.applied_index
    }
    pub fn membership_revision(&self) -> u64 {
        self.membership_revision
    }
    pub fn role(&self) -> LocalRole {
        self.role
    }
    pub fn config(&self) -> &Config {
        &self.effective_config
    }
    pub fn state_sequence(&self) -> u64 {
        self.head.stamp().sequence
    }
}
impl Certificate {
    pub(in crate::cluster) fn with_minimum(
        &self,
        chain: Chain,
        head: crate::state::Head,
        index: u64,
    ) -> Result<Self> {
        self.minimum
            .require_extension(&chain, &self.pin.root_sha384)?;
        let old = self.minimum_head.stamp();
        let next = head.stamp();
        if index < self.minimum_index
            || next.sequence < old.sequence
            || (next.sequence == old.sequence && next.digest != old.digest)
            || (index == self.minimum_index && next != old)
        {
            return Err("service minimum would roll back or fork enrolled state");
        }
        Ok(Self {
            root: self.root.clone(),
            pin: self.pin.clone(),
            receipt: self.receipt.clone(),
            anchor: self.anchor.clone(),
            minimum: chain,
            minimum_head: head,
            minimum_index: index,
            founding: self.founding.clone(),
        })
    }
    pub(crate) fn require_store_attachment(
        &self,
        root: &ApplicationRoot,
        file: &std::fs::File,
        identity: &Identity,
        config: &Config,
    ) -> Result<()> {
        self.require_root(root)?;
        self.require_application_owner(file)?;
        self.require_context(identity, config)
    }
    pub(in crate::cluster) fn require_read_role(
        &self,
        db: &Connection,
        identity: &Identity,
    ) -> Result<()> {
        if db.is_autocommit() {
            return Err("service role requires a verified pinned read");
        }
        let roles = crate::cluster::membership::Applied::load(db)?
            .configuration()
            .to_raft();
        let view = crate::cluster::authority::view::Current::load(db)?
            .ok_or("service role authority missing")?;
        let member = view
            .members
            .iter()
            .find(|member| member.node_id == identity.node_id())
            .ok_or("service local member is not active")?;
        if (!roles.voters.contains(&identity.node_id())
            && !roles.voters_outgoing.contains(&identity.node_id())
            && !roles.learners.contains(&identity.node_id()))
            || member.machine_key_id != identity.key_id()
            || member.admission_instance_id.as_deref() != Some(self.pin.target.instance_id.as_str())
        {
            return Err("service local instance, key or role is no longer authorized");
        }
        Ok(())
    }
    /// The pin must be provided independently. This read-only loader may inspect
    /// a quarantined candidate; it does not release quarantine or acquire the
    /// component locks required by a Store/consensus owner.
    pub fn load(database: &Path, pin: &Pin, identity: &Identity, config: &Config) -> Result<Self> {
        let parent = database
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(|_| "role admission parent unavailable")?;
        private_directory(&parent)?;
        let database = parent.join(
            database
                .file_name()
                .ok_or("invalid role admission database path")?,
        );
        let authority = config
            .authority
            .as_ref()
            .ok_or("role admission requires independent founding root")?;
        authority.validate()?;
        let configured = FoundingRoot::load(&authority.document_file, &authority.root_sha384)?;
        if authority.root_sha384 != pin.root_sha384
            || config.cluster_id != pin.target.scope
            || config.cluster_id != identity.scope()
            || config.node_id != identity.node_id()
            || config.node_id != pin.target.node_id
            || configured.summary()?.cluster_id != config.cluster_id
        {
            return Err("role admission configured authority or local identity differs");
        }
        let bytes = read(&database.with_extension("admission.json"), MAX_RECORD)?;
        let (record, verified) = certificate(&bytes, pin, identity)?;
        let head = verified
            .enrollment
            .content
            .minimum_head
            .clone()
            .ok_or("role admission requires source-attested logical minimum")?;
        if configured.encode()? != verified.enrollment.content.chain.root().encode()? {
            return Err("role admission document differs from independent root");
        }
        let anchor = serde_json::to_vec(&crate::admission::ServiceAnchor {
            version: 4,
            admission: pin.target.clone(),
        })
        .map_err(|_| "role admission anchor encoding failed")?;
        if read(&database.with_extension("sqlite.lock"), 65536)? != anchor
            || crate::identity::fingerprint(&anchor) != record.content.current.anchor_sha384
        {
            return Err("role admission anchor differs from certificate");
        }
        let raft = parent.join("raft");
        private_directory(&raft)?;
        if config
            .directory
            .canonicalize()
            .map_err(|_| "role admission log directory unavailable")?
            != raft
            || read(&raft.join("node.lock"), 65536)? != crate::admission::node_anchor(&pin.target)?
        {
            return Err("role admission log and application instance differ");
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&database)
            .map_err(|_| "role admission application unavailable")?;
        let root = ApplicationRoot::capture(&database, &file, pin.target.clone())?;
        let founding = Trust::from_document(
            &config.cluster_id,
            serde_json::from_slice(&configured.encode_trust()?)
                .map_err(|_| "role admission founding trust invalid")?,
        )?;
        Ok(Self {
            root,
            pin: pin.clone(),
            receipt: bytes.into(),
            anchor,
            minimum: verified.enrollment.content.chain.clone(),
            minimum_head: head,
            minimum_index: verified.enrollment.content.index,
            founding,
        })
    }
    fn require_context(&self, identity: &Identity, config: &Config) -> Result<()> {
        self.root.require_current()?;
        if config
            .directory
            .canonicalize()
            .map_err(|_| "role admission log directory unavailable")?
            != self
                .root
                .path()
                .parent()
                .ok_or("role admission log parent unavailable")?
                .join("raft")
        {
            return Err("role admission log directory changed");
        }
        if identity.scope() != self.pin.target.scope
            || identity.node_id() != self.pin.target.node_id
            || config.cluster_id != self.pin.target.scope
            || config.node_id != self.pin.target.node_id
            || config.authority.as_ref().map(|root| &root.root_sha384)
                != Some(&self.pin.root_sha384)
            || read(
                &self.root.path().with_extension("admission.json"),
                MAX_RECORD,
            )?
            .as_slice()
                != self.receipt.as_ref()
            || read(&self.root.path().with_extension("sqlite.lock"), 65536)? != self.anchor
            || read(&config.directory.join("node.lock"), 65536)?
                != crate::admission::node_anchor(&self.pin.target)?
        {
            return Err("role admission context changed");
        }
        Ok(())
    }
    /// Verify actual mutable state in a pinned transaction. Initial snapshot/log
    /// byte hashes are deliberately not permanent live-state checks. All new
    /// application state must still be rooted, complete, current-key possessed
    /// and at/above the independently source-attested minimum.
    pub fn verify_application(
        &self,
        db: &Connection,
        identity: &Identity,
        config: &Config,
    ) -> Result<Observation> {
        self.application(db, identity, config, None)
            .map(|(observation, _)| observation)
    }
    fn application(
        &self,
        db: &Connection,
        identity: &Identity,
        config: &Config,
        runtime: Option<&crate::cluster::authority::runtime::Runtime>,
    ) -> Result<(Observation, crate::cluster::authority::runtime::Persisted)> {
        let (persisted, applied) = match runtime {
            Some(runtime) => self.state(db, identity, config, Some(runtime))?,
            None => self.verify_state(db, identity, config)?,
        };
        persisted.require_local(db, identity)?;
        let membership = crate::cluster::membership::Applied::load(db)?;
        let roles = membership.configuration().to_raft();
        let view = crate::cluster::authority::view::Current::load(db)?
            .ok_or("role application membership view missing")?;
        let member = view
            .members
            .iter()
            .find(|member| member.node_id == identity.node_id())
            .ok_or("role application local descriptor missing")?;
        if member.admission_instance_id.as_deref() != Some(self.pin.target.instance_id.as_str())
            || member.machine_key_id != identity.key_id()
        {
            return Err("role application local instance or key changed");
        }
        let role = if roles.voters.contains(&identity.node_id())
            || roles.voters_outgoing.contains(&identity.node_id())
        {
            LocalRole::Voter
        } else {
            LocalRole::Learner
        };
        let mut effective_config = config.clone();
        effective_config.peers = view.peers();
        effective_config.directory = self
            .root
            .path()
            .parent()
            .ok_or("role log parent unavailable")?
            .join("raft");
        effective_config.validate_effective(membership.configuration())?;
        self.require_context(identity, config)?;
        let observation = Observation {
            applied_index: applied,
            membership_revision: persisted
                .chain
                .as_ref()
                .ok_or("role application rooted history missing")?
                .verify(&self.pin.root_sha384)?
                .revision(),
            role,
            effective_config,
            head: persisted.head.clone(),
            chain: persisted
                .chain
                .as_ref()
                .ok_or("role application rooted history missing")?
                .clone(),
        };
        Ok((observation, persisted))
    }
    /// Verify protected state and the source-attested floor without granting a
    /// local role. A committed removal must remain persistable even though the
    /// removed identity can no longer open or serve that state. Callers that
    /// serve requests must separately require current local possession/role.
    pub(crate) fn verify_state(
        &self,
        db: &Connection,
        identity: &Identity,
        config: &Config,
    ) -> Result<(crate::cluster::authority::runtime::Persisted, u64)> {
        self.state(db, identity, config, None)
    }
    fn state(
        &self,
        db: &Connection,
        identity: &Identity,
        config: &Config,
        runtime: Option<&crate::cluster::authority::runtime::Runtime>,
    ) -> Result<(crate::cluster::authority::runtime::Persisted, u64)> {
        self.require_context(identity, config)?;
        if db.is_autocommit() {
            return Err("role application requires a pinned transaction");
        }
        let path = Path::new(
            db.path()
                .ok_or("role application must use its actual file")?,
        );
        let parent = path
            .parent()
            .ok_or("role application path unavailable")?
            .canonicalize()
            .map_err(|_| "role application parent unavailable")?;
        if parent.join(
            path.file_name()
                .ok_or("role application filename unavailable")?,
        ) != self.root.path()
        {
            return Err("role certificate cannot authorize another application file");
        }
        if !crate::schema::verify(db)? {
            return Err("role application requires exact cluster schema");
        }
        let authority = crate::cluster::authority::runtime::Expected::pinned(
            &self.pin.target.scope,
            &self.pin.root_sha384,
        )?;
        // This seed derives ONLY from independently pinned role admission. It
        // does not relax configured-trust validation in any normal opener.
        let persisted = authority.persisted(db, &self.founding, runtime)?;
        let applied: i64 = db
            .query_row(
                "SELECT applied FROM cluster_state WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .map_err(|_| "role application boundary unavailable")?;
        let applied = u64::try_from(applied).map_err(|_| "invalid role application boundary")?;
        self.require_minimum(&persisted, applied)?;
        self.require_context(identity, config)?;
        Ok((persisted, applied))
    }
    /// A verified staged snapshot may use another file. This floor check grants
    /// neither ownership of that file nor permission for the local node to serve.
    pub(in crate::cluster) fn require_minimum(
        &self,
        persisted: &crate::cluster::authority::runtime::Persisted,
        applied: u64,
    ) -> Result<()> {
        let chain = persisted
            .chain
            .as_ref()
            .ok_or("role application rooted history missing")?;
        self.minimum
            .require_extension(chain, &self.pin.root_sha384)?;
        let stamp = persisted.head.stamp();
        let minimum = self.minimum_head.stamp();
        if applied < self.minimum_index
            || stamp.sequence < minimum.sequence
            || (stamp.sequence == minimum.sequence && stamp.digest != minimum.digest)
        {
            return Err("role application predates or forks source-attested logical minimum");
        }
        Ok(())
    }
    pub fn binding(&self) -> &Binding {
        &self.pin.target
    }

    pub(crate) fn opening_cache(
        &self,
        db: &Connection,
        identity: &Identity,
        config: &Config,
        policy: &str,
    ) -> Result<(
        std::sync::Arc<crate::cluster::authority::runtime::Cached>,
        Observation,
    )> {
        let runtime = self.runtime(config, policy)?;
        let (observation, persisted) = self.application(db, identity, config, Some(&runtime))?;
        Ok((
            std::sync::Arc::new(self.protect_cache(persisted.cache(db)?)),
            observation,
        ))
    }

    pub(crate) fn require_application_owner(&self, file: &std::fs::File) -> Result<()> {
        crate::cluster::authority::enrollment::application::installation::recovery::require_lock(
            &self.root.path().with_extension("sqlite.lock"),
            file,
        )
    }
    pub(crate) fn application_path(&self) -> &Path {
        self.root.path()
    }
    pub(crate) fn require_context_for_store(
        &self,
        identity: &Identity,
        config: &Config,
    ) -> Result<()> {
        self.require_context(identity, config)
    }
    pub(in crate::cluster) fn runtime(
        &self,
        config: &Config,
        policy: &str,
    ) -> Result<crate::cluster::authority::runtime::Runtime> {
        crate::cluster::authority::runtime::Runtime::load(config, &self.founding, policy)
    }
    pub(in crate::cluster) fn founding_seed(&self) -> &Trust {
        &self.founding
    }
    pub(in crate::cluster) fn manifest(&self) -> &str {
        &self.pin.manifest_sha384
    }
    pub(in crate::cluster) fn require_node_owner(
        &self,
        config: &Config,
        file: &std::fs::File,
    ) -> Result<()> {
        crate::cluster::authority::enrollment::application::installation::recovery::require_lock(
            &config.directory.join("node.lock"),
            file,
        )
    }
    pub(in crate::cluster) fn require_root(&self, root: &ApplicationRoot) -> Result<()> {
        self.root.require_same(root)
    }
    pub(in crate::cluster) fn protect_cache(
        &self,
        cache: crate::cluster::authority::runtime::Cached,
    ) -> crate::cluster::authority::runtime::Cached {
        cache.with_source_minimum(self.minimum_head.stamp(), self.minimum_index)
    }
}
