//! Root binding shared by runtime storage and public-only inspection.
use super::{digest, FoundingRoot};
use crate::{
    cluster::{Config, Peer, Result},
    integrity::Trust,
};
use rusqlite::{Connection, OptionalExtension};

#[derive(Clone)]
pub(crate) struct Expected {
    scope: String,
    pin: Option<String>,
}
pub(crate) struct Runtime {
    root: FoundingRoot,
    current_identity_policy: String,
}
/// Pinned storage verification, never a permit to publish live peer authority.
pub(crate) struct Persisted {
    pub(crate) head: crate::state::Head,
    pub(crate) trust: Trust,
    pub(crate) stored: Option<Stored>,
    pub(crate) chain: Option<super::successor::Chain>,
    pub(crate) receipts: Vec<super::application::Receipt>,
}
impl Persisted {
    pub(crate) fn require_local(
        &self,
        db: &Connection,
        identity: &crate::integrity::Identity,
    ) -> Result<()> {
        let configuration = crate::cluster::membership::Applied::load(db)?;
        let roles = configuration.configuration().to_raft();
        let node = identity.node_id();
        if !roles.voters.contains(&node)
            && !roles.voters_outgoing.contains(&node)
            && !roles.learners.contains(&node)
        {
            return Err("cluster opening local member is not active");
        }
        let applied: u64 = db
            .query_row(
                "SELECT applied FROM cluster_state WHERE singleton=1",
                [],
                |r| {
                    let value: i64 = r.get(0)?;
                    u64::try_from(value).map_err(|_| rusqlite::Error::InvalidQuery)
                },
            )
            .map_err(|_| "cluster opening boundary unavailable")?;
        let frame = serde_json::to_vec(&(
            "keyloom:opening-possession:v1",
            identity.scope(),
            self.stored.as_ref().map(|stored| &stored.digest),
            node,
            self.head.stamp(),
            crate::crypto::random::<32>()?,
        ))
        .map_err(|_| "cluster opening possession context unavailable")?;
        for (purpose, sequence) in [
            (
                crate::integrity::Purpose::StateManifest,
                self.head.stamp().sequence.checked_add(1),
            ),
            (crate::integrity::Purpose::RaftEntry, applied.checked_add(1)),
        ] {
            let sequence = sequence.ok_or("cluster opening sequence exhausted")?;
            let proof = identity.sign_current_with(&self.trust, purpose, sequence, &frame)?;
            self.trust
                .verify_current(purpose, sequence, &frame, &proof)?;
        }
        Ok(())
    }
    pub(crate) fn cache(&self, db: &Connection) -> Result<Cached> {
        let minimum = self
            .receipts
            .last()
            .and_then(|r| self.chain.as_ref()?.operation(r.operation_id()))
            .map(|r| r.boundary().clone());
        Ok(Cached {
            trust: self.trust.clone(),
            binding: authority_binding(db)?,
            rooted: self.stored.is_some(),
            minimum,
            source_minimum: None,
        })
    }
    pub(crate) fn require_extension(&self, next: &Self) -> Result<()> {
        match (&self.chain, &next.chain) {
            (None, None) => Ok(()),
            (Some(current), Some(incoming)) => {
                if current.root().summary()?.root_sha384 != incoming.root().summary()?.root_sha384 {
                    return Err("snapshot founding authority changed");
                }
                if let Some(receipt) = self.receipts.last() {
                    let id = receipt.operation_id();
                    let old = current
                        .operation(id)
                        .ok_or("current membership tip missing")?;
                    let new = incoming
                        .operation(id)
                        .ok_or("snapshot would roll back membership authority")?;
                    if old.digest()? != new.digest()? {
                        return Err("snapshot membership history fork");
                    }
                }
                Ok(())
            }
            _ => Err("snapshot rooted authority mode changed"),
        }
    }
}
/// Immutable authority verified at startup or an owned committed transition.
#[derive(Clone)]
pub(crate) struct Cached {
    pub(crate) trust: Trust,
    binding: Vec<u8>,
    rooted: bool,
    minimum: Option<super::successor::Boundary>,
    source_minimum: Option<(crate::state::Stamp, u64)>,
}
impl Cached {
    pub(crate) fn with_source_minimum(
        mut self,
        stamp: crate::state::Stamp,
        applied_index: u64,
    ) -> Self {
        self.source_minimum = Some((stamp, applied_index));
        self
    }
    pub(crate) fn verify(&self, db: &Connection) -> Result<crate::state::Head> {
        self.verify_observed(db).map(|(head, _)| head)
    }
    pub(crate) fn verify_observed(
        &self,
        db: &Connection,
    ) -> Result<(crate::state::Head, crate::state::ContentObservation)> {
        // Inventory verification already validates the signed schema before
        // querying data. No authority or application value is returned until
        // the cache binding below also agrees in this same pinned transaction.
        let (head, observation) = crate::state::verify_observed(db, &self.trust)?;
        if authority_binding(db)? != self.binding {
            return Err("storage authority changed outside its committed owner");
        }
        if self.rooted {
            let (version, applied): (i64, i64) = db
                .query_row(
                    "SELECT version,applied FROM cluster_state WHERE singleton=1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|_| "cached application boundary unavailable")?;
            let version =
                u64::try_from(version).map_err(|_| "invalid cached application version")?;
            let applied = u64::try_from(applied).map_err(|_| "invalid cached application index")?;
            if self
                .source_minimum
                .as_ref()
                .is_some_and(|(minimum, index)| {
                    let actual = head.stamp();
                    applied < *index
                        || actual.sequence < minimum.sequence
                        || (actual.sequence == minimum.sequence && actual.digest != minimum.digest)
                })
            {
                return Err("cached source-attested application minimum mismatch");
            }
            if version > applied
                || version.checked_add(2) != Some(head.stamp().sequence)
                || self.minimum.as_ref().is_some_and(|b| {
                    version < b.application_version
                        || applied < b.applied_index
                        || head.stamp().sequence < b.state_sequence
                })
            {
                return Err("cached authority application boundary mismatch");
            }
        }
        Ok((head, observation))
    }
}
fn authority_binding(db: &Connection) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha384};
    if db.is_autocommit() {
        return Err("authority cache requires a pinned transaction");
    }
    let mut hash = Sha384::new();
    hash.update(b"keyloom:storage-authority-cache:v1");
    let mut rows = 0_usize;
    let mut bytes = 0_usize;
    for (table, sql) in [
        ("root", "SELECT * FROM cluster_authority ORDER BY singleton"),
        (
            "view",
            "SELECT * FROM cluster_membership_view ORDER BY singleton",
        ),
        (
            "chain",
            "SELECT * FROM cluster_membership_chain ORDER BY singleton",
        ),
        (
            "receipts",
            "SELECT * FROM cluster_membership_receipts ORDER BY revision",
        ),
    ] {
        hash.update(table.as_bytes());
        let mut query = db
            .prepare(sql)
            .map_err(|_| "authority cache inventory unavailable")?;
        let columns = query.column_count();
        let mut values = query
            .query([])
            .map_err(|_| "authority cache inventory unavailable")?;
        while let Some(row) = values
            .next()
            .map_err(|_| "authority cache row unavailable")?
        {
            rows += 1;
            if rows > 64 {
                return Err("authority cache row bound exceeded");
            }
            hash.update([1]);
            hash.update((columns as u64).to_le_bytes());
            for column in 0..columns {
                use rusqlite::types::ValueRef;
                let (kind, data): (u8, std::borrow::Cow<'_, [u8]>) = match row
                    .get_ref(column)
                    .map_err(|_| "authority cache value unavailable")?
                {
                    ValueRef::Null => (0, std::borrow::Cow::Borrowed(&[])),
                    ValueRef::Integer(v) => (1, std::borrow::Cow::Owned(v.to_le_bytes().to_vec())),
                    ValueRef::Real(v) => (
                        2,
                        std::borrow::Cow::Owned(v.to_bits().to_le_bytes().to_vec()),
                    ),
                    ValueRef::Text(v) => (3, std::borrow::Cow::Borrowed(v)),
                    ValueRef::Blob(v) => (4, std::borrow::Cow::Borrowed(v)),
                };
                bytes = bytes
                    .checked_add(data.len())
                    .ok_or("authority cache byte overflow")?;
                if bytes > 2 * 1024 * 1024 {
                    return Err("authority cache byte bound exceeded");
                }
                hash.update([kind]);
                hash.update((data.len() as u64).to_le_bytes());
                hash.update(data);
            }
        }
        hash.update([0]);
    }
    Ok(hash.finalize().to_vec())
}
impl Runtime {
    fn configured_root(config: &Config, trust: &Trust) -> Result<FoundingRoot> {
        let pin = config
            .authority
            .as_ref()
            .ok_or("founding authority pin required")?;
        pin.validate()?;
        let root = FoundingRoot::load(&pin.document_file, &pin.root_sha384)?;
        root.validate_binding(&config.cluster_id, trust)?;
        Ok(root)
    }
    pub(crate) fn preflight(config: &Config, identity: &crate::integrity::Identity) -> Result<()> {
        let root = Self::configured_root(config, identity.verifier())?;
        if config.node_id != identity.node_id()
            || !root.descriptors.iter().any(|d| d.node_id == config.node_id)
        {
            return Err("rooted local machine identity mismatch");
        }
        let context = Self {
            current_identity_policy: root.identity_policy_sha384.clone(),
            root,
        };
        context.resolve(config.clone())?;
        Ok(())
    }
    pub(crate) fn load(config: &Config, trust: &Trust, policy: &str) -> Result<Self> {
        if !digest(policy) {
            return Err("rooted startup requires a loaded identity policy");
        }
        let root = Self::configured_root(config, trust)?;
        let runtime = Self {
            root,
            current_identity_policy: policy.into(),
        };
        Ok(runtime)
    }
    /// Existing storage must still verify the exact configured trust against its
    /// independently pinned committed chain before any live authority is used.
    pub(crate) fn load_existing(config: &Config, trust: &Trust, policy: &str) -> Result<Self> {
        if !digest(policy) {
            return Err("rooted startup requires a loaded identity policy");
        }
        let pin = config
            .authority
            .as_ref()
            .ok_or("founding authority pin required")?;
        pin.validate()?;
        let root = FoundingRoot::load(&pin.document_file, &pin.root_sha384)?;
        if root.cluster_id != config.cluster_id || trust.scope() != config.cluster_id {
            return Err("rooted existing startup scope mismatch");
        }
        Ok(Self {
            root,
            current_identity_policy: policy.into(),
        })
    }
    pub(crate) fn resolve(&self, mut config: Config) -> Result<Config> {
        config.peers = self
            .root
            .descriptors
            .iter()
            .map(|d| Peer {
                id: d.node_id,
                address: d.address.clone(),
                server_name: d.server_name.clone(),
                certificate_sha384: d.certificate_sha384[0].clone(),
                additional_certificate_sha384: d.certificate_sha384[1..].to_vec(),
            })
            .collect();
        config.validate()?;
        Ok(config)
    }
}

impl FoundingRoot {
    fn validate_binding(&self, scope: &str, trust: &Trust) -> Result<()> {
        if self.cluster_id != scope
            || self.cluster_id != trust.scope()
            || crate::identity::fingerprint(&self.encode_trust()?) != trust.trust_digest()
        {
            return Err("founding authority requires its exact explicit public trust");
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Stored {
    digest: String,
    body: Vec<u8>,
}
impl Stored {
    pub(crate) fn verified_root(&self, pin: &str) -> Result<FoundingRoot> {
        if self.digest != pin {
            return Err("stored founding authority pin mismatch");
        }
        let root = FoundingRoot::parse(&self.body, pin)?;
        if root.encode()? != self.body {
            return Err("noncanonical stored authority");
        }
        Ok(root)
    }
    pub(crate) fn load(db: &Connection) -> Result<Option<Self>> {
        if db.is_autocommit() {
            return Err("authority read requires a pinned transaction");
        }
        let count: i64 = db
            .query_row("SELECT count(*) FROM cluster_authority", [], |r| r.get(0))
            .map_err(|_| "authority inventory unavailable")?;
        if !(0..=1).contains(&count) {
            return Err("invalid authority inventory");
        }
        let stored=db.query_row("SELECT format,root_sha384,length(document),document FROM cluster_authority WHERE singleton=1",[],|row| {
            if row.get::<_,i64>(0)?!=1 || !(1..=super::MAX_BYTES as i64).contains(&row.get::<_,i64>(2)?) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok(Self {digest:row.get(1)?,body:row.get(3)?})
        }).optional().map_err(|_|"invalid founding authority record")?;
        if stored.is_some() != (count == 1) {
            return Err("invalid founding authority singleton");
        }
        Ok(stored)
    }
    pub(crate) fn initialize(db: &Connection, runtime: Option<&Runtime>) -> Result<()> {
        if db.is_autocommit() {
            return Err("authority initialization requires a transaction");
        }
        if let Some(runtime) = runtime {
            let stored = Self {
                digest: runtime.root.summary()?.root_sha384,
                body: runtime.root.encode()?,
            };
            stored.copy_genesis(db)?;
        }
        Ok(())
    }
    pub(crate) fn copy_genesis(&self, db: &Connection) -> Result<()> {
        if db.is_autocommit() {
            return Err("authority copy requires a transaction");
        }
        db.execute(
            "INSERT INTO cluster_authority VALUES(1,1,?1,?2)",
            rusqlite::params![self.digest, self.body],
        )
        .map_err(|_| "authority initialization failed")?;
        let root = FoundingRoot::parse(&self.body, &self.digest)?;
        super::view::Current::initialize(db, &root)?;
        super::durable::Stored::initialize_genesis(db, &root)?;
        Ok(())
    }
}
impl Expected {
    pub(in crate::cluster) fn pinned(scope: &str, pin: &str) -> Result<Self> {
        if !crate::profile::identifier(scope) || !digest(pin) {
            return Err("invalid pinned application authority");
        }
        Ok(Self {
            scope: scope.into(),
            pin: Some(pin.into()),
        })
    }
    /// Validate independent configuration before opening mutable application state.
    pub(crate) fn for_opening(
        config: &Config,
        identity: &crate::integrity::Identity,
    ) -> Result<Self> {
        config.validate()?;
        if config.cluster_id != identity.scope() || config.node_id != identity.node_id() {
            return Err("cluster opening machine identity mismatch");
        }
        if let Some(pin) = &config.authority {
            let root = FoundingRoot::load(&pin.document_file, &pin.root_sha384)?;
            if root.cluster_id != config.cluster_id {
                return Err("cluster opening root scope mismatch");
            }
        } else if identity.node_ids() != config.peers.iter().map(|p| p.id).collect() {
            return Err("cluster opening unrooted trust roster mismatch");
        }
        Ok(Self::new(config))
    }
    /// Existing state grants read access only, never voting ownership or unseal.
    pub(crate) fn opening_cache(
        &self,
        db: &Connection,
        identity: &crate::integrity::Identity,
    ) -> Result<Cached> {
        let persisted = self.persisted(db, identity.verifier(), None)?;
        persisted.require_local(db, identity)?;
        persisted.cache(db)
    }
    /// Read-only projection of verified committed state and the current owner view.
    pub(crate) fn membership_status(
        &self,
        db: &Connection,
        configured: &Trust,
        observation: &crate::cluster::peer_authority::Observation,
    ) -> Result<super::MembershipStatus> {
        observation.require_application(db)?;
        let persisted = self.persisted(db, configured, None)?;
        let membership = crate::cluster::membership::Applied::load(db)?;
        let current = super::view::Current::load(db)?;
        let applied: i64 = db
            .query_row(
                "SELECT applied FROM cluster_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "membership boundary unavailable")?;
        let status = super::MembershipStatus {
            cluster_id: self.scope.clone(),
            mode: if current.is_none() {
                "fixed-unrooted"
            } else if persisted.receipts.is_empty() {
                "fixed-rooted"
            } else {
                "managed-rooted"
            }
            .into(),
            snapshot: "local_committed".into(),
            local_node: observation.view.config.node_id,
            applied_index: u64::try_from(applied).map_err(|_| "invalid membership boundary")?,
            online_changes_available: self.pin.is_some(),
            online_actions: if self.pin.is_some() {
                crate::cluster::membership::planning::ONLINE_ACTIONS
                    .iter()
                    .map(|s| (*s).into())
                    .collect()
            } else {
                vec![]
            },
            authority: current.map(|v| v.status()).transpose()?,
            configuration: serde_json::to_value(membership.configuration())
                .map_err(|_| "membership configuration unavailable")?,
        };
        observation.require_application(db)?;
        Ok(status)
    }
    pub(crate) fn persisted(
        &self,
        db: &Connection,
        configured: &Trust,
        runtime: Option<&Runtime>,
    ) -> Result<Persisted> {
        if self.pin.is_none() {
            let stored = self.verify(db, configured, runtime)?;
            let head = crate::state::verify(db, configured)?;
            crate::cluster::membership::Applied::load(db)?.require_fixed(&configured.node_ids())?;
            return Ok(Persisted {
                head,
                trust: configured.clone(),
                stored,
                chain: None,
                receipts: vec![],
            });
        }
        let (effective, head) = self.committed_state(db, configured)?;
        let stored = Stored::load(db)?.ok_or("persisted founding authority missing")?;
        let root = stored.verified_root(self.root_pin()?)?;
        if let Some(runtime) = runtime {
            if runtime.root.summary()?.root_sha384 != self.root_pin()? {
                return Err("runtime authority differs from stored root");
            }
            let committed: String = db
                .query_row(
                    "SELECT identity_policy FROM cluster_state WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )
                .map_err(|_| "authority policy unavailable")?;
            let expected = if committed.is_empty() {
                &root.identity_policy_sha384
            } else {
                &committed
            };
            if &runtime.current_identity_policy != expected {
                return Err("loaded identity policy differs from authority state");
            }
        }
        let chain = super::durable::Stored::load(db)?
            .ok_or("persisted membership chain missing")?
            .chain(&root)?;
        Ok(Persisted {
            head,
            trust: effective.verifier().clone(),
            stored: Some(stored),
            chain: Some(chain),
            receipts: super::application::receipt_inventory(db)?,
        })
    }
    pub(crate) fn committed(
        &self,
        db: &Connection,
        trust: &Trust,
    ) -> Result<super::successor::Effective> {
        self.committed_state(db, trust)
            .map(|(effective, _)| effective)
    }
    fn committed_state(
        &self,
        db: &Connection,
        trust: &Trust,
    ) -> Result<(super::successor::Effective, crate::state::Head)> {
        let pin = self.root_pin()?;
        let root = Stored::load(db)?
            .ok_or("committed founding authority missing")?
            .verified_root(pin)?;
        if root.cluster_id != self.scope || trust.scope() != self.scope {
            return Err("committed authority scope mismatch");
        }
        let (effective, head) = super::application::committed_state(db, pin)?;
        let founding = crate::identity::fingerprint(&root.encode_trust()?);
        if trust.trust_digest() != founding
            && trust.trust_digest() != effective.verifier().trust_digest()
        {
            return Err("configured machine trust is not rooted in committed authority");
        }
        Ok((effective, head))
    }
    pub(crate) fn root_pin(&self) -> Result<&str> {
        self.pin
            .as_deref()
            .ok_or("membership administration requires rooted authority")
    }
    pub(crate) fn new(config: &Config) -> Self {
        Self {
            scope: config.cluster_id.clone(),
            pin: config.authority.as_ref().map(|p| p.root_sha384.clone()),
        }
    }
    pub(crate) fn verify(
        &self,
        db: &Connection,
        trust: &Trust,
        runtime: Option<&Runtime>,
    ) -> Result<Option<Stored>> {
        let stored = Stored::load(db)?;
        let view = super::view::Current::load(db)?;
        let chain = super::durable::Stored::load(db)?;
        if !super::application::receipt_inventory(db)?.is_empty() {
            return Err("live membership receipts require the complete online transition path");
        }
        match (&self.pin, &stored) {
            (None, None) => {
                if runtime.is_some() || view.is_some() || chain.is_some() {
                    return Err("unexpected runtime authority");
                }
            }
            (Some(pin), Some(stored)) => {
                if pin != &stored.digest {
                    return Err("stored founding authority pin mismatch");
                }
                let root = FoundingRoot::parse(&stored.body, pin)?;
                if root.encode()? != stored.body {
                    return Err("noncanonical stored authority");
                }
                root.validate_binding(&self.scope, trust)?;
                view.as_ref()
                    .ok_or("current membership view missing")?
                    .require_genesis(&root)?;
                chain
                    .as_ref()
                    .ok_or("membership authority chain missing")?
                    .verify(
                        &root,
                        view.as_ref().ok_or("current membership view missing")?,
                    )?;
                let membership = crate::cluster::membership::Applied::load(db)?;
                membership
                    .configuration()
                    .require_fixed(&root.descriptors.iter().map(|d| d.node_id).collect())?;
                if let Some(runtime) = runtime {
                    if runtime.root.summary()?.root_sha384 != *pin {
                        return Err("runtime authority differs from stored root");
                    }
                    let committed: String = db
                        .query_row(
                            "SELECT identity_policy FROM cluster_state WHERE singleton=1",
                            [],
                            |r| r.get(0),
                        )
                        .map_err(|_| "authority policy unavailable")?;
                    let expected = if committed.is_empty() {
                        &root.identity_policy_sha384
                    } else {
                        &committed
                    };
                    if &runtime.current_identity_policy != expected {
                        return Err("loaded identity policy differs from authority state");
                    }
                }
            }
            (Some(_), None) => return Err("founding authority record missing"),
            (None, Some(_)) => return Err("rooted storage requires its configured authority pin"),
        }
        Ok(stored)
    }
    pub(crate) fn transport(
        &self,
        db: &Connection,
        trust: &Trust,
        mut config: Config,
    ) -> Result<Config> {
        if config.cluster_id != self.scope
            || config.authority.as_ref().map(|pin| &pin.root_sha384) != self.pin.as_ref()
        {
            return Err("Raft transport independent authority mismatch");
        }
        self.persisted(db, trust, None)?;
        if let Some(view) = super::view::Current::load(db)? {
            config.peers = view.peers();
        }
        config
            .validate_effective(crate::cluster::membership::Applied::load(db)?.configuration())?;
        Ok(config)
    }
}
