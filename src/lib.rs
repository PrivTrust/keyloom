#![deny(unsafe_code)]
pub mod api;
pub mod backup;
pub mod concurrency;
pub mod crypto;
#[allow(unsafe_code)]
pub mod platform;
pub mod profile;
pub mod store;

pub mod envelope;
mod hierarchy;
pub mod identity;
pub mod key_lifecycle;
#[cfg(feature = "legacy-migration")]
pub mod migration;

pub mod denial_audit;
pub mod digest;
pub mod lifecycle_audit;
pub mod local_audit;

pub mod operator;

pub mod shamir;

pub mod audit;
pub mod audit_delivery;
pub mod audit_outbox;
pub mod audit_publisher;
pub mod audit_receiver;
pub mod audit_rejection;
pub mod audit_retention;
pub mod audit_transport;
pub mod authorization_recovery;
mod authorization_state;
pub mod cluster;
pub mod configuration;
pub mod integrity;
pub mod service;

pub mod admission;
mod quarantine;
mod schema;
mod state;
mod telemetry;

#[cfg(test)]
#[allow(dead_code)]
mod test_support {
    use crate as service;
    include!("../tests/common/machine.rs");
}
