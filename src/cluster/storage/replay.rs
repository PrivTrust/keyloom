//! Rooted verification of retained log history, without applying or publishing it.
use super::*;
use crate::cluster::authority::{application::Prepared, runtime::Persisted};
use raft::eraftpb::EntryType;

pub(super) struct Verifier {
    state: Persisted,
    applied: u64,
}
impl Verifier {
    pub(super) fn new(state: Persisted, applied: u64) -> Self {
        Self { state, applied }
    }
    pub(super) fn trust(&self) -> &crate::integrity::Trust {
        &self.state.trust
    }
    pub(super) fn entry(&mut self, entry: &Entry) -> Result<()> {
        if entry.entry_type == EntryType::EntryNormal as i32 {
            super::super::decode_proposal(entry, self.trust(), false)?;
            return Ok(());
        }
        let packet = Prepared::from_entry(entry)?;
        let chain = self
            .state
            .chain
            .as_mut()
            .ok_or("unrooted configuration log refused")?;
        let revision = packet.revision();
        let pin = chain.root().summary()?.root_sha384;
        if entry.index <= self.applied {
            let retained = chain
                .operation(revision.intent().operation_id())
                .ok_or("applied configuration log has no rooted outcome")?;
            if retained.digest()? != revision.digest()? {
                return Err("applied configuration log differs from rooted history");
            }
            let receipt = self
                .state
                .receipts
                .iter()
                .find(|r| r.operation_id() == revision.intent().operation_id())
                .ok_or("applied configuration log receipt missing")?;
            packet.verify_receipt(&self.state.trust, receipt)?;
        } else {
            // This extends only a private verification cursor. It authenticates
            // subsequent retained bytes, not commitment or live authority. The
            // normal committed-entry engine must still verify actual SQL state.
            chain.append(revision.clone(), &pin)?;
            self.state.trust = chain.verify(&pin)?.verifier().clone();
            packet.verify_frame(&self.state.trust)?;
        }
        Ok(())
    }
}
