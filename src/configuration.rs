//! Startup configuration and public policy framing shared by service and tooling.
use crate::profile::Registry;
use serde_json::Value;
use std::{collections::BTreeSet, path::PathBuf};
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub id: String,
    pub tenant: String,
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    pub operations: BTreeSet<String>,
    pub profiles: BTreeSet<String>,
    pub requests_per_minute: u32,
}
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub socket: PathBuf,
    pub operator_socket: PathBuf,
    pub database: PathBuf,
    #[serde(default)]
    pub cluster: Option<crate::cluster::Config>,
    #[serde(default)]
    pub integrity: Option<crate::integrity::Config>,
    #[serde(default)]
    pub operator_token_file: Option<PathBuf>,
    #[serde(default)]
    pub identity_file: Option<PathBuf>,
    #[serde(default)]
    pub audit_delivery_file: Option<PathBuf>,
    #[serde(default)]
    pub local_audit_file: Option<PathBuf>,
    #[serde(default)]
    pub authorization_recovery: bool,
    #[serde(default)]
    pub manual_unseal: crate::shamir::ManualUnseal,
    #[serde(default)]
    pub storage_cipher: crate::envelope::StorageCipher,
    pub max_inflight: usize,
    pub registry: Registry,
    pub clients: Vec<Client>,
}

pub fn client_policy(
    id: &str,
    tenant: &str,
    token_hash: &[u8],
    operations: &BTreeSet<String>,
    profiles: &BTreeSet<String>,
    requests_per_minute: u32,
) -> Value {
    serde_json::json!({"id":id,"tenant":tenant,"token_hash":token_hash,"operations":operations,"profiles":profiles,"requests_per_minute":requests_per_minute})
}
pub fn cluster_policy(
    registry: &Registry,
    cipher: crate::envelope::StorageCipher,
    unseal: &crate::shamir::ManualUnseal,
    delivery: Option<Value>,
    local: Option<Value>,
    clients: Vec<Value>,
) -> String {
    serde_json::json!({"registry":registry,"storage_cipher":cipher,"manual_unseal":unseal,"audit_delivery":delivery,"local_audit":local,"clients":clients}).to_string()
}

/// Operations accepted in a configured client authorization policy.
pub fn client_operation(operation: &str) -> bool {
    [
        "profiles",
        "create",
        "public-key",
        "sign",
        "sign-digest",
        "verify-digest",
        "register-public",
        "verify",
        "encapsulate",
        "decapsulate",
        "rotate",
        "disable",
        "delete",
    ]
    .contains(&operation)
}

/// Derive the same public policy inputs as identity-mode service startup,
/// without opening application storage or binding customer/operator sockets.
pub fn learner_policies(
    config: &Service,
    identity: &std::sync::Arc<crate::integrity::Identity>,
) -> Result<(String, String), &'static str> {
    identity_cluster_policies(config, identity, true)
}
pub(crate) fn backup_policies(
    config: &Service,
    identity: &std::sync::Arc<crate::integrity::Identity>,
) -> Result<(String, String), &'static str> {
    identity_cluster_policies(config, identity, false)
}
fn identity_cluster_policies(
    config: &Service,
    identity: &std::sync::Arc<crate::integrity::Identity>,
    require_root: bool,
) -> Result<(String, String), &'static str> {
    config.registry.validate()?;
    if config.operator_token_file.is_some() || config.clients.iter().any(|c| c.token_file.is_some())
    {
        return Err("learner provisioning requires identity mode without static server tokens");
    }
    if !(4..=128).contains(&config.max_inflight) {
        return Err("invalid learner capacity");
    }
    let cluster = config
        .cluster
        .as_ref()
        .ok_or("learner requires cluster configuration")?;
    if cluster.node_id != identity.node_id()
        || cluster.cluster_id != identity.scope()
        || (require_root && cluster.authority.is_none())
    {
        return Err("learner independent cluster identity differs");
    }
    let mut ids = BTreeSet::new();
    let mut clients = Vec::new();
    for client in &config.clients {
        if !crate::profile::identifier(&client.id)
            || !crate::profile::identifier(&client.tenant)
            || !ids.insert(client.id.clone())
            || client.operations.is_empty()
            || client.profiles.is_empty()
            || client.requests_per_minute == 0
            || client.requests_per_minute > 100_000
            || client.operations.iter().any(|op| !client_operation(op))
            || client
                .profiles
                .iter()
                .any(|id| !config.registry.profiles.iter().any(|p| &p.id == id))
        {
            return Err("invalid learner client policy");
        }
        clients.push(client_policy(
            &client.id,
            &client.tenant,
            &[0; 48],
            &client.operations,
            &client.profiles,
            client.requests_per_minute,
        ));
    }
    let policy = crate::identity::IdentityManager::inspect_public_configuration(
        config
            .identity_file
            .as_ref()
            .ok_or("learner identity policy required")?,
        &ids,
        config.manual_unseal.shares(),
        config.manual_unseal.threshold(),
    )?;
    let publisher = config
        .audit_delivery_file
        .as_ref()
        .map(|path| crate::audit_publisher::Prepared::load(path, identity.clone()))
        .transpose()?;
    let local = config
        .local_audit_file
        .as_ref()
        .map(|path| {
            crate::local_audit::Prepared::load(
                path,
                identity.clone(),
                config.storage_cipher,
                publisher.as_ref(),
            )
        })
        .transpose()?;
    let framing = cluster_policy(
        &config.registry,
        config.storage_cipher,
        &config.manual_unseal,
        publisher.as_ref().map(|p| p.policy()),
        local.as_ref().map(|p| p.policy()).transpose()?,
        clients,
    );
    Ok((framing, policy))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn startup_policy_framing_retains_the_existing_manifest_vector() {
        // A framing vector, not a runnable empty-profile configuration.
        let registry = Registry {
            profile_guidance: Vec::new(),
            security_policy: Default::default(),
            profiles: Vec::new(),
            active: Default::default(),
        };
        let clients = vec![client_policy(
            "app",
            "tenant",
            &[0; 48],
            &BTreeSet::from(["create".into(), "public-key".into()]),
            &BTreeSet::from(["key".into()]),
            10,
        )];
        let policy = cluster_policy(
            &registry,
            Default::default(),
            &Default::default(),
            None,
            None,
            clients,
        );
        assert_eq!(crate::identity::fingerprint(policy.as_bytes()),"5225345db52acd05bffbe6aed83d74a3e099ddea2d7c8235f2d9d4b6a4f8c4b36d3c30fb545c3ed89d22b363771f4373");
    }
}
