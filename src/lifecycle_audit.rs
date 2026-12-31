//! Fixed lifecycle categories and honest local evidence extents. An aggregate
//! is lower-detail evidence; no extent here asserts external receiver delivery.
use serde::Serialize;
#[derive(Clone, Copy, Debug)]
pub enum Lifecycle {
    Seal,
    Shutdown,
    FaultSeal,
    UncertainCommitSeal,
    StaleKeyringSeal,
    UnsealCancelled,
}
impl Lifecycle {
    pub(crate) fn operation(self) -> &'static str {
        match self {
            Self::Seal => "seal",
            Self::Shutdown => "shutdown",
            Self::FaultSeal => "fault_seal",
            Self::UncertainCommitSeal => "uncertain_commit_seal",
            Self::StaleKeyringSeal => "stale_keyring_seal",
            Self::UnsealCancelled => "unseal_cancel",
        }
    }
    pub(crate) fn plane(self) -> crate::denial_audit::Plane {
        match self {
            Self::Seal => crate::denial_audit::Plane::Operator,
            _ => crate::denial_audit::Plane::System,
        }
    }
    pub(crate) fn event_kind(self) -> &'static str {
        match self {
            Self::Seal | Self::Shutdown => "shared_audit_unconfirmed",
            _ => "automatic_key_clear",
        }
    }
    pub(crate) fn kind(self) -> crate::denial_audit::Kind {
        match self {
            Self::Seal => crate::denial_audit::Kind::SealAuditFailure,
            Self::Shutdown => crate::denial_audit::Kind::ShutdownAuditFailure,
            Self::FaultSeal => crate::denial_audit::Kind::FaultSeal,
            Self::UncertainCommitSeal => crate::denial_audit::Kind::UncertainCommitSeal,
            Self::StaleKeyringSeal => crate::denial_audit::Kind::StaleKeyringSeal,
            Self::UnsealCancelled => crate::denial_audit::Kind::UnsealCancelled,
        }
    }
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "extent", rename_all = "kebab-case")]
pub enum Recording {
    Exact {
        local_sequence: u64,
        local_event_id: String,
    },
    Aggregate,
    Buffered,
    MemoryOnly,
    KeysNotCleared,
}
impl Recording {
    pub fn durable(&self) -> bool {
        matches!(self, Self::Exact { .. } | Self::Aggregate)
    }
}
