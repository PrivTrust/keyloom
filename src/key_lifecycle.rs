//! Public, nonsecret operator key-maintenance metadata.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Operation {
    Rekey,
    RotateStorage,
}

/// Explicit distribution policy, included in the immutable intent digest.
/// Manual-only remains the default; other policies require explicit selection.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Distribution {
    #[default]
    ManualOnly,
    Availability,
    CompromiseRecovery,
}

#[derive(Default)]
pub(crate) struct DistributionSelection {
    pub distribution: Distribution,
    pub target_nodes: Vec<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceCompletion {
    pub receipt: Receipt,
    /// Members excluded from automatic storage-key preparation by this intent.
    pub excluded_nodes: Vec<u64>,
}

/// Internal peer observations, not an assertion of future failover availability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PreparationAction {
    Status,
    Cancel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PreparationPhase {
    Prepared,
    Committed,
    Adopted,
    Superseded,
    Sealed,
    Retired,
    Expired,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparationObservation {
    pub intent_sha384: String,
    pub target_node: u64,
    pub phase: PreparationPhase,
    pub committed: bool,
    pub expires_at: Option<u64>,
}
impl PreparationObservation {
    pub fn validate_structure(&self) -> Result<(), &'static str> {
        if self.target_node == 0
            || !hex(&self.intent_sha384, 96)
            || self.expires_at.is_some_and(|v| v > i64::MAX as u64)
        {
            return Err("invalid preparation observation binding");
        }
        match (self.phase, self.committed, self.expires_at) {
            (PreparationPhase::Prepared, false, Some(_))
            | (
                PreparationPhase::Committed
                | PreparationPhase::Adopted
                | PreparationPhase::Superseded,
                true,
                None,
            )
            | (PreparationPhase::Sealed, _, None)
            | (
                PreparationPhase::Retired | PreparationPhase::Expired | PreparationPhase::Unknown,
                false,
                None,
            ) => Ok(()),
            _ => Err("invalid preparation observation state"),
        }
    }
}

/// None means no authenticated reply was obtained, rather than a remote rollback.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetObservation {
    pub target_node: u64,
    pub observation: Option<PreparationObservation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancellationStatus {
    pub intent_sha384: String,
    pub local_session_closed: bool,
    pub targets: Vec<TargetObservation>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub version: u32,
    pub session_id: String,
    pub operation: Operation,
    pub distribution: Distribution,
    pub target_nodes: Vec<u64>,
    pub scope: String,
    pub database_id: String,
    pub cipher: crate::envelope::StorageCipher,
    pub machine_authority_sha384: String,
    pub members: Vec<u64>,
    pub cluster_manifest_sha384: Option<String>,
    pub initiating_node: u64,
    pub leader_term: Option<u64>,
    pub current_generation: u64,
    pub proposed_generation: u64,
    pub current_storage_key_version: u32,
    pub proposed_storage_key_version: u32,
    pub current_keyring_commitment: String,
    pub proposed_keyring_commitment: String,
    pub approval_policy_sha384: String,
    pub expires_at: u64,
}
fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Intent {
    /// Historical receipts remain valid after expiry. Live callers separately
    /// enforce both the wall-clock expiry and their local monotonic deadline.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != 1
            || !hex(&self.session_id, 32)
            || !crate::profile::identifier(&self.scope)
            || !hex(&self.database_id, 32)
            || !hex(&self.machine_authority_sha384, 96)
            || !hex(&self.approval_policy_sha384, 96)
            || !hex(&self.current_keyring_commitment, 96)
            || !hex(&self.proposed_keyring_commitment, 96)
            || self.members.is_empty()
            || self.members.len() > 5
            || self.members[0] == 0
            || self.members.windows(2).any(|pair| pair[0] >= pair[1])
            || !self.members.contains(&self.initiating_node)
            || self.current_generation == 0
            || self.proposed_generation > i64::MAX as u64
            || self.current_generation.checked_add(1) != Some(self.proposed_generation)
            || self.current_storage_key_version == 0
            || self.expires_at == 0
        {
            return Err("invalid key-maintenance intent");
        }
        match (&self.cluster_manifest_sha384, self.leader_term) {
            (None, None) if self.members.len() == 1 => {}
            (Some(manifest), Some(term))
                if hex(manifest, 96) && term > 0 && matches!(self.members.len(), 3 | 5) => {}
            _ => return Err("invalid key-maintenance cluster intent"),
        }
        match self.operation {
            Operation::Rekey
                if self.current_storage_key_version == self.proposed_storage_key_version
                    && self.current_keyring_commitment == self.proposed_keyring_commitment => {}
            Operation::RotateStorage
                if self.current_storage_key_version.checked_add(1)
                    == Some(self.proposed_storage_key_version)
                    && self.current_keyring_commitment != self.proposed_keyring_commitment => {}
            _ => return Err("invalid key-maintenance key transition"),
        }
        match self.distribution {
            Distribution::ManualOnly | Distribution::CompromiseRecovery
                if self.target_nodes.is_empty()
                    && (self.distribution == Distribution::ManualOnly
                        || self.operation == Operation::RotateStorage) => {}
            Distribution::Availability
                if self.operation == Operation::RotateStorage
                    && self.cluster_manifest_sha384.is_some()
                    && !self.target_nodes.is_empty()
                    && self.target_nodes.len() < self.members.len()
                    && self.target_nodes.windows(2).all(|pair| pair[0] < pair[1])
                    && self.target_nodes.iter().all(|node| {
                        *node != self.initiating_node && self.members.contains(node)
                    }) => {}
            _ => return Err("invalid key-maintenance distribution policy"),
        }
        Ok(())
    }
    pub fn digest(&self) -> Result<String, &'static str> {
        self.validate()?;
        let encoded = serde_json::to_vec(&("keyloom:key-maintenance-intent:v1", self))
            .map_err(|_| "key-maintenance intent unavailable")?;
        Ok(crate::identity::fingerprint(&encoded))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub version: u32,
    pub session_id: String,
    pub operation: Operation,
    pub generation: u64,
    pub storage_key_version: u32,
    pub intent_sha384: String,
    pub intent: Intent,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuditReceipt {
    version: u32,
    session_id: String,
    operation: Operation,
    generation: u64,
    storage_key_version: u32,
    intent_sha384: String,
}
impl AuditReceipt {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.version != 2
            || !hex(&self.session_id, 32)
            || !hex(&self.intent_sha384, 96)
            || self.generation < 2
            || self.generation > i64::MAX as u64
            || self.storage_key_version == 0
        {
            return Err("invalid key-maintenance audit receipt");
        }
        Ok(())
    }
}
impl Receipt {
    pub(crate) fn audit_metadata(&self) -> AuditReceipt {
        AuditReceipt {
            version: self.version,
            session_id: self.session_id.clone(),
            operation: self.operation,
            generation: self.generation,
            storage_key_version: self.storage_key_version,
            intent_sha384: self.intent_sha384.clone(),
        }
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != 2
            || self.session_id != self.intent.session_id
            || self.operation != self.intent.operation
            || self.generation != self.intent.proposed_generation
            || self.storage_key_version != self.intent.proposed_storage_key_version
            || self.intent_sha384 != self.intent.digest()?
        {
            return Err("invalid key-maintenance receipt");
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    pub session_id: String,
    pub operation: Operation,
    pub intent_sha384: String,
    pub intent: Intent,
    pub current_progress: usize,
    pub current_operators: Vec<String>,
    pub replacement_operators: Vec<String>,
    pub replacement_progress: usize,
    pub threshold: u8,
    pub ready: bool,
    pub committing: bool,
    pub expires_in_seconds: u64,
}
