//! Fixed-roster disaster recovery. No network worker runs during installation.
use super::*;
use prost::Message;
pub(crate) fn precheck(
    raw: &[u8],
    config: &Config,
    identity: &crate::integrity::Identity,
    key: &[u8; 32],
    service: &crate::configuration::Service,
    header: &crate::backup::Header,
) -> Result<()> {
    storage::Persistent::verify_backup(raw, config, identity, key, service, header).map(|_| ())
}
pub(crate) fn install(
    config: &Config,
    database: &std::path::Path,
    policy: &str,
    identity_policy: &str,
    identity: Arc<crate::integrity::Identity>,
    raw: &[u8],
) -> Result<()> {
    let manifest =
        config.manifest_with_trust(policy, identity.verifier(), identity.audit_recipient().id())?;
    let runtime = config
        .authority
        .as_ref()
        .map(|pin| {
            let founding = authority::FoundingRoot::load(&pin.document_file, &pin.root_sha384)?
                .summary()?
                .identity_policy_sha384;
            authority::runtime::Runtime::load(config, identity.verifier(), &founding)
        })
        .transpose()?;
    let owner = storage::Persistent::open_checked(
        config,
        database,
        &manifest,
        true,
        identity,
        runtime.as_ref(),
        || Ok(()),
    )?;
    let snapshot = raft::eraftpb::Snapshot::decode(raw).map_err(|_| "invalid backup snapshot")?;
    owner.install_backup(&snapshot, identity_policy)
}
impl Node {
    pub(crate) fn capture_backup(
        &self,
        key: &[u8; 32],
        cipher: crate::envelope::StorageCipher,
        generation: u64,
        identity_policy: &str,
    ) -> Result<Vec<u8>> {
        if !self.status().is_leader || self.status().faulted {
            return Err("backup requires current leader");
        }
        let bytes = self
            .application
            .get()
            .ok_or("backup owner unavailable")?
            .capture_backup(&self.integrity, key, cipher, generation, identity_policy)?;
        if !self.status().is_leader || self.status().faulted {
            return Err("leader changed during backup");
        }
        Ok(bytes)
    }
}
