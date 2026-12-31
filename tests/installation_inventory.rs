#![cfg(feature = "operator-cli")]
//! Public preparation evidence; all provisioned credentials are disposable test data.
mod common;
use pqc_service::{
    audit_receiver::{Limits, Receiver},
    envelope::StorageCipher,
    identity::fingerprint,
    integrity::{
        inspection::{
            installation::{ConfigurationPin, Installation},
            Scope,
        },
        rollover::Bundle,
        Identity,
    },
    local_audit::LocalOutbox,
    profile::Registry,
    store::Store,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};
fn write(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}
fn pin(path: &Path) -> ConfigurationPin {
    ConfigurationPin {
        file: path.into(),
        sha384: fingerprint(&fs::read(path).unwrap()),
    }
}
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn certificate_pin(node: usize) -> String {
    let bytes = fs::read(fixture(&format!("raft-test-node-{node}.pem"))).unwrap();
    let cert = rustls_pemfile::certs(&mut std::io::BufReader::new(bytes.as_slice()))
        .next()
        .unwrap()
        .unwrap();
    fingerprint(cert.as_ref())
}
fn identity_policy(keys: &Path) -> Value {
    json!({"allow_classical_algorithms":true,"providers":[{"id":"people","kind":"human","issuer":"https://issuer.test","audience":"operators","jwks_file":keys,"allowed_algorithms":["RS256"]},{"id":"machines","kind":"workload","issuer":"https://issuer.test","audience":"workloads","jwks_file":keys,"allowed_algorithms":["RS256"]}],"operators":(1..=5).map(|i|json!({"id":format!("operator-{i}"),"provider":"people","subject":format!("person-{i}"),"share_index":i,"roles":["unseal","status","identity-admin"]})).collect::<Vec<_>>(),"workloads":[{"id":"service","provider":"machines","subject":"app"}]})
}
fn scope(
    root: &Path,
    config: &pqc_service::integrity::Config,
    identity: &Identity,
    name: &str,
) -> Scope {
    let bundle =
        Bundle::new(pqc_service::integrity::read_trust(&config.trusted_keys_file).unwrap())
            .unwrap();
    let anchor = bundle.anchor_digest().unwrap();
    let path = root.join(name);
    fs::write(&path, bundle.encode(&anchor).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    Scope {
        bundle_file: path,
        original_anchor_sha384: anchor,
        successor_bundle_file: None,
        recipient_id: identity.audit_recipient().id().into(),
    }
}
struct Fixture {
    root: tempfile::TempDir,
    installation: Installation,
    service: Value,
    publisher: PathBuf,
    local: PathBuf,
    source: Arc<Identity>,
    database: PathBuf,
    registry: Registry,
    cipher: StorageCipher,
    receiver: Arc<Identity>,
    source_config: pqc_service::integrity::Config,
    receiver_config: pqc_service::integrity::Config,
    source_secret: Vec<u8>,
    receiver_secret: Vec<u8>,
}
impl Fixture {
    fn new(cipher: StorageCipher) -> Self {
        Self::new_with_retention(cipher, None)
    }
    fn new_with_retention(
        cipher: StorageCipher,
        retention: Option<pqc_service::audit_retention::Retention>,
    ) -> Self {
        let root = tempfile::tempdir().unwrap();
        let source_dir = root.path().join("source");
        let receiver_dir = root.path().join("receiver");
        fs::create_dir(&source_dir).unwrap();
        fs::create_dir(&receiver_dir).unwrap();
        let database = source_dir.join("store.sqlite");
        let source_config = common::config(&database);
        let source = Arc::new(Identity::load(&source_config).unwrap());
        let mut receiver_config = common::config(&receiver_dir.join("unused.sqlite"));
        receiver_config.audit_recipient_file = source_config.audit_recipient_file.clone();
        let receiver = Arc::new(Identity::load(&receiver_config).unwrap());
        let mut service: Value =
            serde_json::from_str(include_str!("../config/example.json")).unwrap();
        let registry: Registry = serde_json::from_value(service["registry"].clone()).unwrap();
        let store =
            Store::sealed_with_cipher(&database, &registry, cipher, source.clone()).unwrap();
        let archive_path = receiver_dir.join("archive.sqlite");
        let limits = Limits {
            records: if retention.is_some() { 4 } else { 64 },
            envelope_bytes: 4 * 1024 * 1024,
        };
        let mut archive = Receiver::create_with_retention(
            &archive_path,
            receiver.clone(),
            source.verifier().clone(),
            limits,
            retention.clone(),
        )
        .unwrap();
        let archive_id = archive.statistics().unwrap().database_id;
        store
            .provision_audit_delivery(receiver.verifier(), &archive_id)
            .unwrap();
        store
            .audit(&json!({"operation":"seal","caller":"disposable-test"}))
            .unwrap();
        let (local_outbox, descriptor) = LocalOutbox::create(
            &source_dir.join("local"),
            source.clone(),
            cipher,
            LocalOutbox::default_limits(),
            Some((receiver.verifier(), &archive_id)),
        )
        .unwrap();
        drop(local_outbox);
        drop(store);
        drop(archive);
        let publisher = source_dir.join("publisher.json");
        write(
            &publisher,
            &json!({"receiver":{"scope":receiver.scope(),"trusted_keys_file":receiver_config.trusted_keys_file},"receiver_database_id":archive_id,"transport":{"address":"127.0.0.1:19291","server_name":"localhost","server_ca_file":fixture("raft-test-ca.pem"),"server_sha384":[certificate_pin(2)],"certificate_file":fixture("raft-test-node-1.pem"),"private_key_file":source_dir.join("absent-tls.key"),"timeout_ms":1000},"poll_ms":100,"retry_min_ms":100,"retry_max_ms":1000,"batch_size":4,"outbox":pqc_service::audit_outbox::Limits::default()}),
        );
        let local = source_dir.join("local.json");
        write(&local, &serde_json::to_value(&descriptor).unwrap());
        let receiver_file = receiver_dir.join("config.json");
        write(
            &receiver_file,
            &json!({"database":archive_path,"identity":receiver_config,"producers":{"scope":source.scope(),"trusted_keys_file":source_config.trusted_keys_file},"limits":limits,"retention":retention,"transport":{"listen":"127.0.0.1:19291","certificate_file":fixture("raft-test-node-2.pem"),"private_key_file":receiver_dir.join("absent-tls.key"),"client_ca_file":fixture("raft-test-ca.pem"),"clients":[{"node_id":1,"sha384":[certificate_pin(1)]}],"max_connections":4,"timeout_ms":1000}}),
        );
        let jwks = source_dir.join("jwks.json");
        fs::write(
            &jwks,
            include_bytes!("fixtures/identity-public-test-key.jwks.json"),
        )
        .unwrap();
        let identity = source_dir.join("identity.json");
        write(&identity, &identity_policy(&jwks));
        service["database"] = json!(database);
        service["socket"] = json!(source_dir.join("api/api.sock"));
        service["operator_socket"] = json!(source_dir.join("operator/operator.sock"));
        service["storage_cipher"] = serde_json::to_value(cipher).unwrap();
        service["integrity"] = serde_json::to_value(&source_config).unwrap();
        service["operator_token_file"] = Value::Null;
        service["identity_file"] = json!(identity);
        service["audit_delivery_file"] = json!(publisher);
        service["local_audit_file"] = json!(local);
        service["clients"] = json!([{"id":"service","tenant":"tenant","operations":["profiles","create","public-key"],"profiles":["document-signing"],"requests_per_minute":100}]);
        let service_file = source_dir.join("config.json");
        write(&service_file, &service);
        let scopes = vec![
            scope(root.path(), &source_config, &source, "source-bundle.json"),
            scope(
                root.path(),
                &receiver_config,
                &receiver,
                "receiver-bundle.json",
            ),
        ];
        // The inspection must work after every referenced private file is absent.
        let source_secret = fs::read(&source_config.secret_key_file).unwrap();
        let receiver_secret = fs::read(&receiver_config.secret_key_file).unwrap();
        fs::remove_file(&source_config.secret_key_file).unwrap();
        fs::remove_file(&receiver_config.secret_key_file).unwrap();
        let installation = Installation {
            version: 2,
            scopes,
            services: vec![pin(&service_file)],
            receivers: vec![pin(&receiver_file)],
        };
        Self {
            root,
            installation,
            service,
            publisher,
            local,
            source,
            database,
            registry,
            cipher,
            receiver,
            source_config,
            receiver_config,
            source_secret,
            receiver_secret,
        }
    }
    fn set_service(&self, installation: &mut Installation, value: &Value) {
        let path = &installation.services[0].file;
        write(path, value);
        installation.services[0] = pin(path);
    }
}
fn hashes(root: &Path) -> BTreeMap<PathBuf, String> {
    fn walk(root: &Path, result: &mut BTreeMap<PathBuf, String>) {
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, result)
            } else {
                result.insert(path.clone(), fingerprint(&fs::read(path).unwrap()));
            }
        }
    }
    let mut result = BTreeMap::new();
    walk(root, &mut result);
    result
}
#[test]
fn installation_derives_and_binds_all_configured_artifacts_without_private_files_or_writes() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let f = Fixture::new(cipher);
        let before = hashes(f.root.path());
        let report = f.installation.inspect().unwrap();
        assert_eq!(report.inspection.artifacts, 3);
        assert_eq!(
            report.coverage,
            "configured-components-in-pinned-scopes-only"
        );
        assert_eq!(report.private_references_not_read.len(), 4);
        assert!(report
            .private_references_not_read
            .iter()
            .all(|r| !r.path.exists()));
        assert!(report
            .inspection
            .files
            .iter()
            .any(|e| e.path == f.publisher));
        assert!(report.inspection.files.iter().any(|e| e.path == f.local));
        assert_eq!(before, hashes(f.root.path()));
        let declaration = f.root.path().join("installation.json");
        write(
            &declaration,
            &serde_json::to_value(&f.installation).unwrap(),
        );
        let output = f.root.path().join("report.json");
        let args = [
            "machine-rollover-inventory",
            declaration.to_str().unwrap(),
            output.to_str().unwrap(),
        ];
        let result = Command::new(env!("CARGO_BIN_EXE_pqc-control"))
            .args(args)
            .arg("--insecure-development")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let original = fs::read(&output).unwrap();
        assert!(!Command::new(env!("CARGO_BIN_EXE_pqc-control"))
            .args(args)
            .arg("--insecure-development")
            .output()
            .unwrap()
            .status
            .success());
        assert_eq!(fs::read(&output).unwrap(), original);
        let mut omitted = f.installation.clone();
        omitted.receivers.clear();
        write(&declaration, &serde_json::to_value(&omitted).unwrap());
        let failed_output = f.root.path().join("no-partial-report.json");
        let failure = Command::new(env!("CARGO_BIN_EXE_pqc-control"))
            .args([
                "machine-rollover-inventory",
                declaration.to_str().unwrap(),
                failed_output.to_str().unwrap(),
                "--insecure-development",
            ])
            .output()
            .unwrap();
        assert!(!failure.status.success());
        assert!(!failed_output.exists());
    }
}
#[test]
fn installation_rejects_changed_pins_omitted_components_and_different_storage_policies() {
    let f = Fixture::new(Default::default());
    f.installation
        .inspect()
        .expect("valid baseline installation");
    let mut plan = f.installation.clone();
    plan.receivers.clear();
    assert!(plan.inspect().is_err());
    plan = f.installation.clone();
    plan.scopes.remove(1);
    assert!(plan.inspect().is_err());
    plan = f.installation.clone();
    let mut changed = f.service.clone();
    changed["max_inflight"] = json!(31);
    write(&plan.services[0].file, &changed);
    assert!(plan.inspect().is_err());
    f.set_service(&mut plan, &f.service);
    changed = f.service.clone();
    changed["storage_cipher"] = json!("aes-256-gcm");
    f.set_service(&mut plan, &changed);
    assert!(plan.inspect().is_err());
    changed = f.service.clone();
    changed["registry"]["profiles"][0]["context"] = json!("different-context");
    f.set_service(&mut plan, &changed);
    assert!(plan.inspect().is_err());
    changed = f.service.clone();
    changed["audit_delivery_file"] = Value::Null;
    f.set_service(&mut plan, &changed);
    assert!(plan.inspect().is_err());
    f.set_service(&mut plan, &f.service);
    let descriptor: Value = serde_json::from_slice(&fs::read(&f.local).unwrap()).unwrap();
    let directory = PathBuf::from(descriptor["directory"].as_str().unwrap());
    fs::rename(&directory, directory.with_extension("held")).unwrap();
    assert!(plan.inspect().is_err());
    fs::rename(directory.with_extension("held"), &directory).unwrap();
    assert!(plan.inspect().is_ok());
}
#[test]
fn installation_refuses_wrong_destination_live_custody_and_private_public_aliases() {
    let f = Fixture::new(Default::default());
    f.installation
        .inspect()
        .expect("valid baseline installation");
    let mut plan = f.installation.clone();
    let original = fs::read(&f.publisher).unwrap();
    let mut publisher: Value = serde_json::from_slice(&original).unwrap();
    publisher["receiver_database_id"] = json!("a".repeat(32));
    write(&f.publisher, &publisher);
    assert!(plan.inspect().is_err());
    fs::write(&f.publisher, &original).unwrap();
    let owner =
        Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone()).unwrap();
    assert!(plan.inspect().is_err());
    drop(owner);
    let mut changed = f.service.clone();
    changed["integrity"]["secret_key_file"] = changed["identity_file"].clone();
    f.set_service(&mut plan, &changed);
    assert!(plan.inspect().is_err());
    f.set_service(&mut plan, &f.service);
    fs::set_permissions(&f.publisher, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(plan.inspect().is_err());
    fs::set_permissions(&f.publisher, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(plan.inspect().is_ok());
}

fn return_proof(guard: &Path, decision: &str, phase: &str) -> PathBuf {
    guard.with_extension(format!("return-{decision}.{phase}.json"))
}
fn write_private_bytes(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn candidate(f: &mut Fixture) -> (Arc<Identity>, PathBuf) {
    let boundaries = f.installation.inspect().unwrap().inspection.boundaries;
    let (signer, config, path) = candidate_for(
        f.root.path(),
        &f.installation.scopes[0],
        &f.source,
        &f.source_config,
        "source",
        &boundaries,
    );
    f.installation.scopes[0].successor_bundle_file = Some(path);
    (signer, config)
}
fn candidate_for(
    root: &Path,
    spec: &Scope,
    current: &Identity,
    config: &pqc_service::integrity::Config,
    label: &str,
    boundaries: &[pqc_service::integrity::inspection::Boundary],
) -> (Arc<Identity>, PathBuf, PathBuf) {
    use pqc_service::integrity::{
        generate,
        rollover::{ApprovalRole, PURPOSES},
        VersionRange,
    };
    let bundle = Bundle::load(&spec.bundle_file, &spec.original_anchor_sha384).unwrap();
    let provision = generate(current.scope(), current.node_id()).unwrap();
    let mut next = bundle.genesis.clone();
    next.keys[0].active = false;
    next.keys[0].bounds = PURPOSES
        .into_iter()
        .map(|purpose| {
            (
                purpose,
                VersionRange {
                    from: 0,
                    through: Some(
                        boundaries
                            .iter()
                            .filter(|b| {
                                b.scope == current.scope()
                                    && b.key_id == current.key_id()
                                    && b.purpose == purpose
                            })
                            .map(|b| b.through)
                            .max()
                            .unwrap_or(0)
                            .max(u64::from(
                                purpose == pqc_service::integrity::Purpose::TrustTransition,
                            )),
                    ),
                },
            )
        })
        .collect();
    next.keys.push(provision.public.clone());
    let next_file = root.join(format!("{label}-candidate-trust.json"));
    write(&next_file, &serde_json::to_value(&next).unwrap());
    let private_file = root.join(format!("{label}-candidate-private.json"));
    write_private_bytes(&private_file, provision.secret_document());
    let config = pqc_service::integrity::Config {
        scope: current.scope().into(),
        node_id: current.node_id(),
        trusted_keys_file: next_file,
        secret_key_file: private_file,
        audit_recipient_file: config.audit_recipient_file.clone(),
    };
    let signer = Arc::new(Identity::load(&config).unwrap());
    let config_file = root.join(format!("{label}-candidate-config.json"));
    write(&config_file, &serde_json::to_value(&config).unwrap());
    let mut transition = bundle.prepare(&spec.original_anchor_sha384, next).unwrap();
    transition.previous_approvals.push(
        bundle
            .endorse(
                &spec.original_anchor_sha384,
                &transition,
                current,
                ApprovalRole::PreviousApproval,
            )
            .unwrap(),
    );
    transition.successor_possessions.push(
        bundle
            .endorse(
                &spec.original_anchor_sha384,
                &transition,
                &signer,
                ApprovalRole::SuccessorPossession,
            )
            .unwrap(),
    );
    let successor = bundle
        .append(&spec.original_anchor_sha384, transition)
        .unwrap();
    let path = root.join(format!("{label}-successor-bundle.json"));
    write_private_bytes(
        &path,
        &successor.encode(&spec.original_anchor_sha384).unwrap(),
    );
    (signer, config_file, path)
}
fn witnesses(
    f: &Fixture,
    intent: &pqc_service::integrity::inspection::witness::Intent,
    next: &Identity,
) -> Vec<pqc_service::integrity::inspection::witness::Receipt> {
    use pqc_service::integrity::{inspection::witness::Receipt, rollover::ApprovalRole};
    [
        (&*f.source, ApprovalRole::PreviousApproval),
        (next, ApprovalRole::SuccessorPossession),
        (&*f.receiver, ApprovalRole::PreviousApproval),
        (&*f.receiver, ApprovalRole::SuccessorPossession),
    ]
    .into_iter()
    .map(|(signer, role)| Receipt::issue(&f.installation, intent, signer, role).unwrap())
    .collect()
}
#[test]
fn fresh_inspection_witnesses_bind_both_exact_rosters_and_the_reinspected_graph() {
    use pqc_service::integrity::{
        inspection::witness::{Intent, Phase, Receipt, WitnessSet},
        rollover::ApprovalRole,
    };
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut f = Fixture::new(cipher);
        assert!(Intent::create(&f.installation, 600).is_err());
        let (next, _) = candidate(&mut f);
        let before = hashes(f.root.path());
        let intent = Intent::create(&f.installation, 600).unwrap();
        assert!(Receipt::issue(
            &f.installation,
            &intent,
            &f.source,
            ApprovalRole::SuccessorPossession
        )
        .is_err());
        assert!(Receipt::issue(
            &f.installation,
            &intent,
            &next,
            ApprovalRole::PreviousApproval
        )
        .is_err());
        let receipts = witnesses(&f, &intent, &next);
        assert_eq!(receipts.len(), 4);
        assert!(receipts
            .iter()
            .all(|r| r.phase == Phase::InspectedNotFenced));
        let set = WitnessSet::collect(&f.installation, intent.clone(), receipts.clone()).unwrap();
        assert_eq!(
            set.verify(&f.installation).unwrap().result,
            "verified_inspection_witnesses_not_prepared"
        );
        assert_eq!(before, hashes(f.root.path()));
        let current = Bundle::load(
            &f.installation.scopes[0].bundle_file,
            &f.installation.scopes[0].original_anchor_sha384,
        )
        .unwrap();
        let successor = Bundle::load(
            f.installation.scopes[0]
                .successor_bundle_file
                .as_ref()
                .unwrap(),
            &f.installation.scopes[0].original_anchor_sha384,
        )
        .unwrap();
        let transition = successor.transitions.last().unwrap();
        let unsigned = current
            .prepare(
                &f.installation.scopes[0].original_anchor_sha384,
                transition.next.clone(),
            )
            .unwrap();
        assert!(current
            .collect(
                &f.installation.scopes[0].original_anchor_sha384,
                unsigned,
                vec![
                    pqc_service::integrity::rollover::Endorsement {
                        version: 1,
                        role: ApprovalRole::PreviousApproval,
                        proof: receipts[0].proof.clone()
                    },
                    pqc_service::integrity::rollover::Endorsement {
                        version: 1,
                        role: ApprovalRole::SuccessorPossession,
                        proof: transition.successor_possessions[0].clone()
                    }
                ]
            )
            .is_err());
        let mut topology_proof = receipts.clone();
        topology_proof[0].proof = transition.previous_approvals[0].clone();
        assert!(WitnessSet::collect(&f.installation, intent.clone(), topology_proof).is_err());

        assert!(
            WitnessSet::collect(&f.installation, intent.clone(), receipts[..3].to_vec()).is_err()
        );
        let mut duplicate = receipts.clone();
        duplicate.push(receipts[0].clone());
        assert!(WitnessSet::collect(&f.installation, intent.clone(), duplicate).is_err());
        let mut changed = receipts.clone();
        changed[0].role = ApprovalRole::SuccessorPossession;
        assert!(WitnessSet::collect(&f.installation, intent.clone(), changed).is_err());
        let other = Intent::create(&f.installation, 600).unwrap();
        assert_ne!(intent.fingerprint().unwrap(), other.fingerprint().unwrap());
        assert!(WitnessSet::collect(&f.installation, other, receipts.clone()).is_err());
        let mut changed = receipts.clone();
        changed[0].observed_at += 1;
        assert!(WitnessSet::collect(&f.installation, intent.clone(), changed).is_err());
        let mut changed = receipts.clone();
        changed[0].proof.node_id = 99;
        assert!(WitnessSet::collect(&f.installation, intent.clone(), changed).is_err());
        let mut changed = receipts;
        changed[0].proof.signature = "invalid".into();
        assert!(WitnessSet::collect(&f.installation, intent, changed).is_err());
        let mut changed = f.service.clone();
        changed["max_inflight"] = json!(31);
        let mut installation = f.installation.clone();
        f.set_service(&mut installation, &changed);
        assert!(set.verify(&installation).is_err());
        f.set_service(&mut installation, &f.service);
        assert!(set.verify(&installation).is_ok());
    }
}
#[test]
fn inspection_witness_cli_publishes_only_complete_fresh_non_overwriting_evidence() {
    let mut f = Fixture::new(Default::default());
    let (_, next_config) = candidate(&mut f);
    let root = f.root.path();
    let declaration = root.join("witness-installation.json");
    write(
        &declaration,
        &serde_json::to_value(&f.installation).unwrap(),
    );
    let intent = root.join("intent.json");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_pqc-control"))
            .args(args)
            .arg("--insecure-development")
            .output()
            .unwrap()
    };
    let text = |path: &Path| path.to_str().unwrap().to_owned();
    let (deployment, intent_path) = (text(&declaration), text(&intent));
    assert!(
        run(&["machine-rollover-intent", &deployment, "600", &intent_path])
            .status
            .success()
    );
    let bytes = fs::read(&intent).unwrap();
    assert!(
        !run(&["machine-rollover-intent", &deployment, "600", &intent_path])
            .status
            .success()
    );
    assert_eq!(fs::read(&intent).unwrap(), bytes);
    let mut old_source = f.source_config.clone();
    old_source.secret_key_file = root.join("source-local-private.json");
    write_private_bytes(&old_source.secret_key_file, &f.source_secret);
    let old_source_config = root.join("source-local-config.json");
    write(
        &old_source_config,
        &serde_json::to_value(&old_source).unwrap(),
    );
    let mut old_receiver = f.receiver_config.clone();
    old_receiver.secret_key_file = root.join("receiver-local-private.json");
    write_private_bytes(&old_receiver.secret_key_file, &f.receiver_secret);
    let receiver_config = root.join("receiver-local-config.json");
    write(
        &receiver_config,
        &serde_json::to_value(&old_receiver).unwrap(),
    );
    let mut receipts = Vec::new();
    for (index, (config, role)) in [
        (&old_source_config, "previous-approval"),
        (&next_config, "successor-possession"),
        (&receiver_config, "previous-approval"),
        (&receiver_config, "successor-possession"),
    ]
    .into_iter()
    .enumerate()
    {
        let path = root.join(format!("receipt-{index}.json"));
        let output = run(&[
            "machine-rollover-witness",
            &deployment,
            &intent_path,
            &text(config),
            role,
            &text(&path),
        ]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        receipts.push(text(&path));
    }
    let set = root.join("witnesses.json");
    let set_path = text(&set);
    let mut args = vec![
        "machine-rollover-witnesses",
        &deployment,
        &intent_path,
        &set_path,
    ];
    args.extend(receipts[..3].iter().map(String::as_str));
    assert!(!run(&args).status.success());
    assert!(!set.exists());
    args.push(&receipts[3]);
    let output = run(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let original = fs::read(&set).unwrap();
    assert!(!run(&args).status.success());
    assert_eq!(fs::read(&set).unwrap(), original);
    assert!(
        run(&["machine-rollover-witnesses-check", &deployment, &set_path])
            .status
            .success()
    );
    let encoded = fs::read(&receipts[0]).unwrap();
    assert!(
        serde_json::from_slice::<pqc_service::integrity::rollover::Endorsement>(&encoded).is_err()
    );
    let all = String::from_utf8(original).unwrap();
    assert!(!all.contains("secret_key"));
    assert!(!all.contains("staged-and-fenced"));
    let stage_root = root.join("cli-quarantined");
    let stage_plan = root.join("stage-plan.json");
    let result = run(&[
        "machine-rollover-stage-plan",
        &deployment,
        &set_path,
        &text(&stage_root),
        &text(&stage_plan),
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut approval_paths = Vec::new();
    for (index, (config, role)) in [
        (&old_source_config, "previous-approval"),
        (&next_config, "successor-possession"),
        (&receiver_config, "previous-approval"),
        (&receiver_config, "successor-possession"),
    ]
    .into_iter()
    .enumerate()
    {
        let path = root.join(format!("copy-approval-{index}.json"));
        let result = run(&[
            "machine-rollover-stage-approve",
            &deployment,
            &text(&stage_plan),
            &text(config),
            role,
            &text(&path),
        ]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        approval_paths.push(text(&path));
    }
    let permit_path = root.join("copy-permit.json");
    let plan_path = text(&stage_plan);
    let permit_file = text(&permit_path);
    let mut args = vec![
        "machine-rollover-stage-authorize",
        &deployment,
        &plan_path,
        &permit_file,
    ];
    args.extend(approval_paths[..3].iter().map(String::as_str));
    assert!(!run(&args).status.success());
    assert!(!permit_path.exists());
    args.push(&approval_paths[3]);
    let result = run(&args);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let expected: Value = serde_json::from_slice(&result.stdout).unwrap();
    let expected = expected["permit_sha384"].as_str().unwrap();
    let original = fs::read(&permit_path).unwrap();
    assert!(!run(&args).status.success());
    assert_eq!(fs::read(&permit_path).unwrap(), original);
    let result = run(&["machine-rollover-stage-copy", &deployment, &permit_file]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !run(&["machine-rollover-stage-copy", &deployment, &permit_file])
            .status
            .success()
    );
    let result = run(&["machine-rollover-stage-check", &text(&stage_root), expected]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let status: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(status["activated"], false);
    assert_eq!(status["source_fenced"], false);
    assert_eq!(status["source_freshness_verified"], false);
    let report_file = root.join("captured-inventory.json");
    let report_path = text(&report_file);
    let stage_path = text(&stage_root);
    let inventory_args = [
        "machine-rollover-stage-inventory",
        &deployment,
        &stage_path,
        expected,
        &report_path,
    ];
    let result = run(&inventory_args);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let status: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        status["result"],
        "verified_captured_inventory_not_transformed"
    );
    assert_eq!(status["source_freshness_verified"], false);
    assert_eq!(status["source_fenced"], false);
    assert_eq!(status["activated"], false);
    assert_eq!(
        fs::metadata(&report_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let report_bytes = fs::read(&report_file).unwrap();
    let report: Value = serde_json::from_slice(&report_bytes).unwrap();
    assert_eq!(report["inventory"]["inspection"]["artifacts"], 3);
    assert!(!run(&inventory_args).status.success());
    assert_eq!(fs::read(&report_file).unwrap(), report_bytes);
    let rejected_file = root.join("rejected-captured-inventory.json");
    assert!(!run(&[
        "machine-rollover-stage-inventory",
        &deployment,
        &stage_path,
        &"0".repeat(96),
        &text(&rejected_file)
    ])
    .status
    .success());
    assert!(!rejected_file.exists());
}

fn stage_approvals(
    f: &Fixture,
    next: &Identity,
    plan: &pqc_service::integrity::inspection::staging::Plan,
) -> Vec<pqc_service::integrity::inspection::staging::Approval> {
    use pqc_service::integrity::{inspection::staging::Approval, rollover::ApprovalRole};
    [
        (&*f.source, ApprovalRole::PreviousApproval),
        (next, ApprovalRole::SuccessorPossession),
        (&*f.receiver, ApprovalRole::PreviousApproval),
        (&*f.receiver, ApprovalRole::SuccessorPossession),
    ]
    .into_iter()
    .map(|(signer, role)| Approval::issue(&f.installation, plan, signer, role).unwrap())
    .collect()
}
#[test]
fn quarantined_graph_copy_preserves_populated_sources_and_cannot_open_as_live_state() {
    use pqc_service::integrity::inspection::{
        staging,
        witness::{Intent, WitnessSet},
    };
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut f = Fixture::new(cipher);
        let store = Store::open_with_cipher(
            &f.database,
            zeroize::Zeroizing::new([23; 32]),
            &f.registry,
            cipher,
            f.source.clone(),
        )
        .unwrap();
        let profile = f
            .registry
            .profiles
            .iter()
            .find(|p| p.algorithm == pqc_service::profile::Algorithm::MlDsa87)
            .unwrap()
            .clone();
        let (public, secret) = pqc_service::crypto::generate(&profile.algorithm).unwrap();
        store
            .insert(
                pqc_service::store::KeyMetadata {
                    id: "preserved-key".into(),
                    tenant: "tenant".into(),
                    profile,
                    public_key: public,
                    created_at: pqc_service::identity::now(),
                    replaces: None,
                },
                &secret,
            )
            .unwrap();
        store.disable("tenant", "preserved-key").unwrap();
        drop(store);
        let (next, _) = candidate(&mut f);
        let intent = Intent::create(&f.installation, 600).unwrap();
        let receipts = witnesses(&f, &intent, &next);
        let witnessed = WitnessSet::collect(&f.installation, intent, receipts.clone()).unwrap();
        let target = f.root.path().join("quarantined-copy");
        let plan = staging::Plan::create(&f.installation, witnessed, &target).unwrap();
        let original = plan
            .objects
            .iter()
            .map(|o| (o.source.clone(), fs::read(&o.source).unwrap()))
            .collect::<BTreeMap<_, _>>();
        assert!(!plan
            .objects
            .iter()
            .any(|o| o.source == f.source_config.secret_key_file
                || o.source == f.receiver_config.secret_key_file));
        let approvals = stage_approvals(&f, &next, &plan);
        assert!(
            staging::Permit::collect(&f.installation, plan.clone(), approvals[..3].to_vec())
                .is_err()
        );
        let mut cross = approvals.clone();
        cross[0].proof = receipts[0].proof.clone();
        assert!(staging::Permit::collect(&f.installation, plan.clone(), cross).is_err());
        let mut moved = plan.clone();
        moved.root = f.root.path().join("other-copy");
        assert!(staging::Permit::collect(&f.installation, moved, approvals.clone()).is_err());
        let permit = staging::Permit::collect(&f.installation, plan, approvals).unwrap();
        let status = permit.copy_quarantined(&f.installation).unwrap();
        assert!(!status.activated && !status.source_fenced);
        assert!(status.source_freshness_verified);
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for object in &permit.plan.objects {
            assert_eq!(
                fs::read(target.join(&object.name)).unwrap(),
                original[&object.source]
            );
            assert_eq!(fs::read(&object.source).unwrap(), original[&object.source]);
        }
        assert!(permit.copy_quarantined(&f.installation).is_err());
        let checked = staging::check(&target, &permit.fingerprint().unwrap()).unwrap();
        assert!(!checked.source_freshness_verified);
        let inventory =
            staging::inventory(&f.installation, &target, &permit.fingerprint().unwrap()).unwrap();
        assert!(
            !inventory.activated
                && !inventory.source_fenced
                && !inventory.source_freshness_verified
        );
        assert_eq!(inventory.inventory.inspection.artifacts, 3);
        assert_eq!(
            inventory.inventory.inspection.files.len(),
            permit.plan.objects.len()
        );
        assert!(staging::inventory(&f.installation, &target, &"0".repeat(96)).is_err());
        let mut wrong_declaration = f.installation.clone();
        wrong_declaration.receivers.clear();
        assert!(
            staging::inventory(&wrong_declaration, &target, &permit.fingerprint().unwrap())
                .is_err()
        );
        assert!(staging::check(&target, &"0".repeat(96)).is_err());
        let blob = target.join(
            &permit
                .plan
                .objects
                .iter()
                .find(|o| o.source == f.database)
                .unwrap()
                .name,
        );
        let before = fs::read_dir(&target).unwrap().count();
        assert_eq!(
            Store::sealed_with_cipher(&blob, &f.registry, cipher, f.source.clone()).err(),
            Some("quarantined staging paths cannot serve live state")
        );
        assert_eq!(fs::read_dir(&target).unwrap().count(), before);
        let receiver_path: PathBuf =
            serde_json::from_slice::<Value>(&fs::read(&f.installation.receivers[0].file).unwrap())
                .unwrap()["database"]
                .as_str()
                .unwrap()
                .into();
        let receiver_blob = target.join(
            &permit
                .plan
                .objects
                .iter()
                .find(|o| o.source == receiver_path)
                .unwrap()
                .name,
        );
        assert_eq!(
            Receiver::open(
                &receiver_blob,
                f.receiver.clone(),
                f.source.verifier().clone(),
                Limits {
                    records: 64,
                    envelope_bytes: 4 * 1024 * 1024
                }
            )
            .err(),
            Some("quarantined staging paths cannot serve live state")
        );
        assert!(LocalOutbox::create(
            &target.join("local"),
            f.source.clone(),
            cipher,
            LocalOutbox::default_limits(),
            None
        )
        .is_err());
        assert!(!target.join("local").exists());
        let alias = f.root.path().join("stage-alias");
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        assert_eq!(
            Store::sealed_with_cipher(
                &alias.join(blob.file_name().unwrap()),
                &f.registry,
                cipher,
                f.source.clone()
            )
            .err(),
            Some("quarantined staging paths cannot serve live state")
        );
        fs::write(&blob, b"changed").unwrap();
        assert!(staging::check(&target, &permit.fingerprint().unwrap()).is_err());
        assert!(
            staging::inventory(&f.installation, &target, &permit.fingerprint().unwrap()).is_err()
        );
        fs::write(&blob, &original[&f.database]).unwrap();
        assert!(staging::check(&target, &permit.fingerprint().unwrap()).is_ok());

        let alias_blob = f.root.path().join("payload-hard-link");
        fs::hard_link(&blob, &alias_blob).unwrap();
        assert!(staging::check(&target, &permit.fingerprint().unwrap()).is_err());
        fs::remove_file(alias_blob).unwrap();
        fs::set_permissions(&blob, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(staging::check(&target, &permit.fingerprint().unwrap()).is_err());
        fs::set_permissions(&blob, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(target.join("unexpected"), b"not approved").unwrap();
        assert!(staging::check(&target, &permit.fingerprint().unwrap()).is_err());
        fs::remove_file(target.join("unexpected")).unwrap();
        let marker = target.join(".keyloom-staging");
        let original_marker = fs::read(&marker).unwrap();
        fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink(f.root.path().join("absent-marker"), &marker).unwrap();
        assert!(staging::check(&target, &permit.fingerprint().unwrap()).is_err());
        assert_eq!(
            Store::sealed_with_cipher(&blob, &f.registry, cipher, f.source.clone()).err(),
            Some("quarantined staging paths cannot serve live state")
        );
        fs::remove_file(&marker).unwrap();
        write_private_bytes(&marker, &original_marker);
        assert!(staging::check(&target, &permit.fingerprint().unwrap()).is_ok());
        let source_dir = f.database.parent().unwrap();
        let held = f.root.path().join("source-held");
        fs::rename(source_dir, &held).unwrap();
        assert!(staging::check(&target, &permit.fingerprint().unwrap()).is_ok());
        // Every public/private path in source configuration now points at an
        // absent original. Reinspection must use captured descriptors only.
        let historical =
            staging::inventory(&f.installation, &target, &permit.fingerprint().unwrap()).unwrap();
        assert!(!historical.source_freshness_verified);
        assert_eq!(
            fingerprint(&serde_json::to_vec(&historical.inventory).unwrap()),
            permit.plan.witnesses.intent.inspection_sha384
        );
        fs::rename(&held, source_dir).unwrap();
    }
}
#[test]
fn quarantine_copy_refuses_source_overlap_changed_inputs_and_competing_destinations() {
    use pqc_service::integrity::inspection::{
        staging,
        witness::{Intent, WitnessSet},
    };
    let mut f = Fixture::new(Default::default());
    let (next, _) = candidate(&mut f);
    let intent = Intent::create(&f.installation, 600).unwrap();
    let receipts = witnesses(&f, &intent, &next);
    let witnessed = WitnessSet::collect(&f.installation, intent, receipts).unwrap();
    assert!(staging::Plan::create(
        &f.installation,
        witnessed.clone(),
        &f.database.parent().unwrap().join("stage")
    )
    .is_err());
    let target = f.root.path().join("competing");
    let plan = staging::Plan::create(&f.installation, witnessed.clone(), &target).unwrap();
    let approvals = stage_approvals(&f, &next, &plan);
    let permit = staging::Permit::collect(&f.installation, plan, approvals).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(target.join("existing-data"), b"preserve").unwrap();
    assert!(permit.copy_quarantined(&f.installation).is_err());
    assert_eq!(fs::read(target.join("existing-data")).unwrap(), b"preserve");

    let parent = f.root.path().join("output-parent");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let parent_target = parent.join("copy");
    let parent_plan =
        staging::Plan::create(&f.installation, witnessed.clone(), &parent_target).unwrap();
    let parent_approvals = stage_approvals(&f, &next, &parent_plan);
    let parent_permit =
        staging::Permit::collect(&f.installation, parent_plan, parent_approvals).unwrap();
    let held = f.root.path().join("output-parent-held");
    fs::rename(&parent, &held).unwrap();
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(parent_permit.copy_quarantined(&f.installation).is_err());
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&held).unwrap().count(), 0);
    let target = f.root.path().join("changed-source");
    let plan = staging::Plan::create(&f.installation, witnessed, &target).unwrap();
    let approvals = stage_approvals(&f, &next, &plan);
    let permit = staging::Permit::collect(&f.installation, plan, approvals).unwrap();
    let mut changed = f.service.clone();
    changed["max_inflight"] = json!(31);
    let mut installation = f.installation.clone();
    f.set_service(&mut installation, &changed);
    assert!(permit.copy_quarantined(&installation).is_err());
    assert!(!target.exists());
}

#[test]
fn authorized_local_transformation_and_receiver_preserve_records_for_both_ciphers() {
    use pqc_service::integrity::inspection::transformation::preparation as prep;
    use pqc_service::{
        denial_audit::{Collector, Kind as DenialKind, Plane},
        integrity::{
            inspection::{
                staging, transformation as transform,
                witness::{Intent, Receipt as Witness, WitnessSet},
                Artifact,
            },
            rollover::ApprovalRole,
        },
    };
    fn run(args: &[&str]) -> std::process::Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
        command.args(args);
        if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
            command.arg("--insecure-development");
        }
        command.output().unwrap()
    }
    fn success(result: std::process::Output) -> Value {
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice(&result.stdout).unwrap()
    }
    fn text(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }
    for (cipher, retaining) in [
        (StorageCipher::ChaCha20Poly1305, false),
        (StorageCipher::Aes256Gcm, false),
        (StorageCipher::ChaCha20Poly1305, true),
        (StorageCipher::Aes256Gcm, true),
    ] {
        let retention = retaining.then(|| pqc_service::audit_retention::Retention {
            version: 1,
            max_prune_records: 16,
            streams: vec![
                pqc_service::audit_retention::StreamPolicy {
                    stream: pqc_service::audit::Stream::Local,
                    node: 1,
                    first_sequence: 1,
                },
                pqc_service::audit_retention::StreamPolicy {
                    stream: pqc_service::audit::Stream::Standalone,
                    node: 1,
                    first_sequence: 1,
                },
            ],
        });
        let mut f = Fixture::new_with_retention(cipher, retention.clone());
        let receiver_config: Value =
            serde_json::from_slice(&fs::read(&f.installation.receivers[0].file).unwrap()).unwrap();
        let archive_path = PathBuf::from(receiver_config["database"].as_str().unwrap());
        let publisher: Value = serde_json::from_slice(&fs::read(&f.publisher).unwrap()).unwrap();
        let archive_id = publisher["receiver_database_id"].as_str().unwrap();
        let descriptor: pqc_service::local_audit::Descriptor =
            serde_json::from_slice(&fs::read(&f.local).unwrap()).unwrap();
        let mut archive = Receiver::open_with_retention(
            &archive_path,
            f.receiver.clone(),
            f.source.verifier().clone(),
            serde_json::from_value(receiver_config["limits"].clone()).unwrap(),
            retention,
        )
        .unwrap();
        let source_store = Store::open_with_cipher(
            &f.database,
            zeroize::Zeroizing::new([23; 32]),
            &f.registry,
            cipher,
            f.source.clone(),
        )
        .unwrap();
        let profile = f
            .registry
            .profiles
            .iter()
            .find(|p| p.algorithm == pqc_service::profile::Algorithm::MlDsa87)
            .unwrap()
            .clone();
        let (public, secret) = pqc_service::crypto::generate(&profile.algorithm).unwrap();
        source_store
            .insert(
                pqc_service::store::KeyMetadata {
                    id: "preserved-disabled-key".into(),
                    tenant: "tenant".into(),
                    profile,
                    public_key: public,
                    created_at: pqc_service::identity::now(),
                    replaces: None,
                },
                &secret,
            )
            .unwrap();
        source_store
            .disable("tenant", "preserved-disabled-key")
            .unwrap();
        let identities = pqc_service::identity::IdentityManager::load(
            PathBuf::from(f.service["identity_file"].as_str().unwrap()),
            ["service".into()].into(),
            5,
            3,
            &source_store,
        )
        .unwrap();
        identities
            .change(&source_store, "fixture-administrator", "operator-5", true)
            .unwrap();
        identities
            .revoke_token(
                &source_store,
                "fixture-administrator",
                &"a".repeat(96),
                pqc_service::identity::now() + 7200,
            )
            .unwrap();
        drop(identities);
        for event in 0..8 {
            if event != 0 {
                source_store
                    .audit(&json!({"operation":"seal","caller":"disposable-test","round":event}))
                    .unwrap();
            }
            let (cursor, request) = source_store
                .pending_audit_delivery(f.receiver.verifier(), archive_id)
                .unwrap()
                .unwrap();
            let mut receipt = archive.receive(&request).unwrap();
            if event == 0 {
                // A lost reply is retried before the source commits it. The
                // receiver counter now runs ahead of event allocation indexes.
                receipt = archive.receive(&request).unwrap();
                assert_eq!(receipt.record_index, 1);
                assert_eq!(receipt.counter, 2);
            }
            source_store
                .acknowledge_audit_delivery(f.receiver.verifier(), &cursor, &request, &receipt)
                .unwrap();
        }
        drop(source_store);
        let mut local = LocalOutbox::open(
            &descriptor,
            f.source.clone(),
            cipher,
            Some((f.receiver.verifier(), archive_id)),
        )
        .unwrap();
        let collector = Collector::default();
        collector.record(Plane::Customer, DenialKind::Authentication);
        local.flush(&collector, &mut None).unwrap();
        local.freeze().unwrap();
        let (cursor, request) = local.pending().unwrap().unwrap();
        let receipt = archive.receive(&request).unwrap();
        local
            .acknowledge(f.receiver.verifier(), &cursor, &request, &receipt)
            .unwrap();
        collector.record(Plane::Customer, DenialKind::Authentication);
        local.flush(&collector, &mut None).unwrap();
        local.freeze().unwrap();
        collector.record(Plane::Operator, DenialKind::Authentication);
        local.flush(&collector, &mut None).unwrap();
        drop(local);
        let before_archive = archive.checkpoint().unwrap();
        let archive_stats = archive.statistics().unwrap();
        assert!(archive_stats.counter > archive_stats.allocated);
        assert_eq!(archive_stats.retention_enabled, retaining);
        if retaining {
            assert!(archive_stats.pruned_records > 0);
            assert!(archive_stats.last_prune.is_some());
            assert_eq!(archive_stats.streams.len(), 2);
        }
        drop(archive);
        let before_state: Value =
            serde_json::from_slice(&fs::read(descriptor.directory.join("denials.json")).unwrap())
                .unwrap();
        assert_eq!(before_state["content"]["allocated"], 2);
        assert_eq!(
            before_state["content"]["cursor"]["acknowledged_sequence"],
            1
        );
        assert!(!before_state["content"]["pending"].is_null());
        let boundaries = f.installation.inspect().unwrap().inspection.boundaries;
        let (next, next_config, source_bundle) = candidate_for(
            f.root.path(),
            &f.installation.scopes[0],
            &f.source,
            &f.source_config,
            "source",
            &boundaries,
        );
        f.installation.scopes[0].successor_bundle_file = Some(source_bundle);
        let (next_receiver, next_receiver_config, next_bundle) = candidate_for(
            f.root.path(),
            &f.installation.scopes[1],
            &f.receiver,
            &f.receiver_config,
            "receiver",
            &boundaries,
        );
        f.installation.scopes[1].successor_bundle_file = Some(next_bundle);
        let signers = [
            (&*f.source, ApprovalRole::PreviousApproval),
            (&*next, ApprovalRole::SuccessorPossession),
            (&*f.receiver, ApprovalRole::PreviousApproval),
            (&*next_receiver, ApprovalRole::SuccessorPossession),
        ];
        let intent = Intent::create(&f.installation, 1800).unwrap();
        let witnesses = signers
            .iter()
            .map(|(signer, role)| Witness::issue(&f.installation, &intent, signer, *role).unwrap())
            .collect();
        let witnessed = WitnessSet::collect(&f.installation, intent, witnesses).unwrap();
        let captured_root = f.root.path().join("predecessor-capture");
        let copy_plan = staging::Plan::create(&f.installation, witnessed, &captured_root).unwrap();
        let copy_approvals: Vec<_> = signers
            .iter()
            .map(|(signer, role)| {
                staging::Approval::issue(&f.installation, &copy_plan, signer, *role).unwrap()
            })
            .collect();
        let capture =
            staging::Permit::collect(&f.installation, copy_plan, copy_approvals.clone()).unwrap();
        capture.copy_quarantined(&f.installation).unwrap();
        let original = capture
            .plan
            .objects
            .iter()
            .map(|o| (o.source.clone(), fs::read(&o.source).unwrap()))
            .collect::<BTreeMap<_, _>>();
        let graph = f.installation.inspect().unwrap();
        let parent = f.root.path().join("transformed-parts");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let components = graph
            .derived_plan
            .artifacts
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let (kind, scope, node_id) = match a {
                    Artifact::Service { scope, node_id, .. } => {
                        (transform::Kind::Service, scope, *node_id)
                    }
                    Artifact::LocalAudit { scope, node_id, .. } => {
                        (transform::Kind::LocalAudit, scope, *node_id)
                    }
                    Artifact::Receiver {
                        receiver_scope,
                        receiver_node,
                        ..
                    } => (transform::Kind::Receiver, receiver_scope, *receiver_node),
                };
                transform::RequestedOutput {
                    component: transform::Component {
                        kind,
                        scope: scope.clone(),
                        node_id,
                    },
                    root: parent.join(format!("component-{i}")),
                }
            })
            .collect::<Vec<_>>();
        let outputs = transform::Outputs {
            version: 1,
            components,
        };
        let mut omitted = outputs.clone();
        omitted.components.pop();
        assert!(transform::Plan::create(
            &f.installation,
            &captured_root,
            &capture.fingerprint().unwrap(),
            omitted
        )
        .is_err());
        let mut overlap = outputs.clone();
        overlap.components[0].root = descriptor.directory.join("transformed");
        assert!(transform::Plan::create(
            &f.installation,
            &captured_root,
            &capture.fingerprint().unwrap(),
            overlap
        )
        .is_err());
        let installation_file = f.root.path().join("transformation-installation.json");
        write(
            &installation_file,
            &serde_json::to_value(&f.installation).unwrap(),
        );
        let outputs_file = f.root.path().join("transformation-outputs.json");
        write(&outputs_file, &serde_json::to_value(&outputs).unwrap());
        let plan_file = f.root.path().join("transformation-plan.json");
        let installation_path = text(&installation_file);
        let plan_path = text(&plan_file);
        let capture_hash = capture.fingerprint().unwrap();
        let plan_args = [
            "machine-rollover-transform-plan",
            &installation_path,
            &text(&captured_root),
            &capture_hash,
            &text(&outputs_file),
            &plan_path,
        ];
        success(run(&plan_args));
        let plan = transform::Plan::load(&plan_file).unwrap();
        assert_eq!(plan.version, 4);
        assert!(!run(&plan_args).status.success());
        let old_source_config = f.root.path().join("source-previous-config.json");
        let old_receiver_config = f.root.path().join("receiver-previous-config.json");
        write_private_bytes(&f.source_config.secret_key_file, &f.source_secret);
        write_private_bytes(&f.receiver_config.secret_key_file, &f.receiver_secret);
        write(
            &old_source_config,
            &serde_json::to_value(&f.source_config).unwrap(),
        );
        write(
            &old_receiver_config,
            &serde_json::to_value(&f.receiver_config).unwrap(),
        );
        let mut approval_files = Vec::new();
        let mut approvals = Vec::new();
        for (i, (config, role)) in [
            (&old_source_config, "previous-approval"),
            (&next_config, "successor-possession"),
            (&old_receiver_config, "previous-approval"),
            (&next_receiver_config, "successor-possession"),
        ]
        .into_iter()
        .enumerate()
        {
            let file = f
                .root
                .path()
                .join(format!("transformation-approval-{i}.json"));
            success(run(&[
                "machine-rollover-transform-approve",
                &installation_path,
                &plan_path,
                &text(config),
                role,
                &text(&file),
            ]));
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
            approvals.push(transform::Approval::load(&file).unwrap());
            approval_files.push(text(&file));
        }
        assert!(
            transform::Permit::collect(&f.installation, plan.clone(), approvals[..3].to_vec())
                .is_err()
        );
        let mut cross_domain = approvals.clone();
        cross_domain[0].proof = copy_approvals[0].proof.clone();
        assert!(transform::Permit::collect(&f.installation, plan.clone(), cross_domain).is_err());
        let mut duplicated = approvals.clone();
        duplicated[3] = duplicated[0].clone();
        assert!(transform::Permit::collect(&f.installation, plan.clone(), duplicated).is_err());
        let mut downgraded = plan.clone();
        downgraded.version = 3;
        assert!(
            transform::Permit::collect(&f.installation, downgraded, approvals.clone()).is_err()
        );
        let mut downgraded_approval = approvals.clone();
        downgraded_approval[0].version = 3;
        assert!(
            transform::Permit::collect(&f.installation, plan.clone(), downgraded_approval).is_err()
        );
        let mut changed = plan.clone();
        changed.outputs[0].root = parent.join("different-root");
        assert!(transform::Permit::collect(&f.installation, changed, approvals.clone()).is_err());
        let permit_file = f.root.path().join("transformation-permit.json");
        let permit_path = text(&permit_file);
        let mut authorize_args = vec![
            "machine-rollover-transform-authorize",
            &installation_path,
            &plan_path,
            &permit_path,
        ];
        authorize_args.extend(approval_files[..3].iter().map(String::as_str));
        assert!(!run(&authorize_args).status.success());
        assert!(!permit_file.exists());
        authorize_args.push(&approval_files[3]);
        success(run(&authorize_args));
        let permit = transform::Permit::load(&permit_file).unwrap();
        let permit_bytes = fs::read(&permit_file).unwrap();
        assert!(!run(&authorize_args).status.success());
        assert_eq!(fs::read(&permit_file).unwrap(), permit_bytes);
        let component = transform::Component {
            kind: transform::Kind::LocalAudit,
            scope: f.source.scope().into(),
            node_id: f.source.node_id(),
        };
        let output = permit
            .plan
            .outputs
            .iter()
            .find(|o| o.component == component)
            .unwrap();
        assert!(permit
            .transform_local(&f.installation, &component, &f.source)
            .is_err());
        let service = permit
            .plan
            .outputs
            .iter()
            .find(|o| o.component.kind == transform::Kind::Service)
            .unwrap();
        assert!(permit
            .transform_local(&f.installation, &service.component, &next)
            .is_err());
        let held_parent = parent.with_extension("held");
        fs::rename(&parent, &held_parent).unwrap();
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(permit
            .transform_local(&f.installation, &component, &next)
            .is_err());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
        fs::remove_dir(&parent).unwrap();
        fs::rename(&held_parent, &parent).unwrap();
        let original_config = fs::read(&f.installation.services[0].file).unwrap();
        fs::write(&f.installation.services[0].file, b"changed configuration").unwrap();
        assert!(permit
            .transform_local(&f.installation, &component, &next)
            .is_err());
        assert!(!output.root.exists());
        fs::write(&f.installation.services[0].file, &original_config).unwrap();
        fs::create_dir(&output.root).unwrap();
        assert!(permit
            .transform_local(&f.installation, &component, &next)
            .is_err());
        assert_eq!(fs::read_dir(&output.root).unwrap().count(), 0);
        fs::remove_dir(&output.root).unwrap();
        let result = success(run(&[
            "machine-rollover-transform-local",
            &installation_path,
            &text(&permit_file),
            &text(&next_config),
        ]));
        assert_eq!(result["source_freshness_verified"], true);
        assert_eq!(result["source_fenced"], false);
        assert_eq!(result["activated"], false);
        assert_eq!(result["phase"], "transformed-component-not-activated");
        let after_state: Value =
            serde_json::from_slice(&fs::read(output.root.join("denials.json")).unwrap()).unwrap();
        for field in ["allocated", "events", "pending", "last_batch"] {
            assert_eq!(
                before_state["content"][field], after_state["content"][field],
                "changed preserved field {field}"
            );
        }
        for field in [
            "acknowledged_sequence",
            "receiver_counter",
            "pruned_through",
            "receiver_database_id",
            "limits",
            "source_scope",
            "stream",
            "stream_node",
        ] {
            assert_eq!(
                before_state["content"]["cursor"][field],
                after_state["content"]["cursor"][field]
            );
        }
        assert_eq!(
            after_state["content"]["policy"]["trust_sha384"],
            next.verifier().trust_digest()
        );
        assert_eq!(
            after_state["content"]["cursor"]["receiver_trust_sha384"],
            next_receiver.verifier().trust_digest()
        );
        assert_eq!(
            after_state["content"]["revision"].as_u64().unwrap(),
            before_state["content"]["revision"].as_u64().unwrap() + 1
        );
        let permit_hash = permit.fingerprint().unwrap();
        let check_args = [
            "machine-rollover-transform-check",
            &installation_path,
            &text(&output.root),
            &permit_hash,
        ];
        let checked = success(run(&check_args));
        assert_eq!(checked["source_freshness_verified"], false);
        assert!(!run(&[
            "machine-rollover-transform-local",
            &installation_path,
            &text(&permit_file),
            &text(&next_config)
        ])
        .status
        .success());
        let output_descriptor = pqc_service::local_audit::Descriptor {
            directory: output.root.clone(),
            database_id: descriptor.database_id.clone(),
            limits: descriptor.limits,
        };
        assert_eq!(
            LocalOutbox::open(
                &output_descriptor,
                next.clone(),
                cipher,
                Some((next_receiver.verifier(), archive_id))
            )
            .err(),
            Some("quarantined staging paths cannot serve live state")
        );
        assert!(staging::check(&output.root, &permit_hash).is_err());
        assert!(transform::check(&f.installation, &output.root, &"0".repeat(96)).is_err());
        // Even valid successor signatures cannot authorize changing preserved
        // denial counts. Re-sign the altered state and receipt independently;
        // the allowed-change validator must still reject the component.
        #[derive(serde::Serialize, serde::Deserialize)]
        struct SignedLocal {
            content: Box<serde_json::value::RawValue>,
            proof: pqc_service::integrity::Proof,
        }
        #[derive(serde::Serialize, serde::Deserialize)]
        struct TransformedManifest {
            version: u32,
            permit: transform::Permit,
            receipt: transform::Receipt,
        }
        let state_path = output.root.join("denials.json");
        let manifest_path = output.root.join("manifest.json");
        let marker_path = output.root.join(".keyloom-staging");
        let saved_state = fs::read(&state_path).unwrap();
        let saved_manifest = fs::read(&manifest_path).unwrap();
        let saved_marker = fs::read(&marker_path).unwrap();
        let mut altered: SignedLocal = serde_json::from_slice(&saved_state).unwrap();
        let counts_changed = altered
            .content
            .get()
            .replacen("\"count\":1", "\"count\":2", 1);
        assert_ne!(counts_changed, altered.content.get());
        altered.content = serde_json::value::RawValue::from_string(counts_changed).unwrap();
        let frame =
            serde_json::to_vec(&("keyloom:local-denial-state:v3", &altered.content)).unwrap();
        let revision = after_state["content"]["revision"].as_u64().unwrap();
        altered.proof = next
            .sign(
                pqc_service::integrity::Purpose::LocalAuditState,
                revision,
                &frame,
            )
            .unwrap();
        next.verifier()
            .verify_current(
                pqc_service::integrity::Purpose::LocalAuditState,
                revision,
                &frame,
                &altered.proof,
            )
            .unwrap();
        let altered_state = serde_json::to_vec(&altered).unwrap();
        let mut altered_manifest: TransformedManifest =
            serde_json::from_slice(&saved_manifest).unwrap();
        let receipt = &mut altered_manifest.receipt;
        receipt.payloads[1].bytes = altered_state.len() as u64;
        receipt.payloads[1].sha384 = fingerprint(&altered_state);
        let frame = serde_json::to_vec(&(
            "keyloom:component-transformation-receipt:v4",
            4,
            &receipt.component,
            receipt.epoch,
            &receipt.plan_sha384,
            &receipt.preservation,
            &receipt.payloads,
        ))
        .unwrap();
        receipt.proof = next
            .sign(
                pqc_service::integrity::Purpose::TrustTransition,
                receipt.epoch,
                &frame,
            )
            .unwrap();
        next.verifier()
            .verify_current(
                pqc_service::integrity::Purpose::TrustTransition,
                receipt.epoch,
                &frame,
                &receipt.proof,
            )
            .unwrap();
        let mut marker: Value = serde_json::from_slice(&saved_marker).unwrap();
        marker["receipt_sha384"] = json!(fingerprint(&serde_json::to_vec(&receipt).unwrap()));
        fs::write(&state_path, &altered_state).unwrap();
        fs::write(
            &manifest_path,
            serde_json::to_vec(&altered_manifest).unwrap(),
        )
        .unwrap();
        fs::write(&marker_path, serde_json::to_vec(&marker).unwrap()).unwrap();
        assert_eq!(
            transform::check(&f.installation, &output.root, &permit_hash).err(),
            Some("local rollover changed preserved state or component authority")
        );
        fs::write(&state_path, &saved_state).unwrap();
        fs::write(&manifest_path, &saved_manifest).unwrap();
        fs::write(&marker_path, &saved_marker).unwrap();
        assert!(transform::check(&f.installation, &output.root, &permit_hash).is_ok());
        assert!(permit
            .transform_service(&f.installation, &service.component, &f.source)
            .is_err());
        let service_result = success(run(&[
            "machine-rollover-transform-service",
            &installation_path,
            &text(&permit_file),
            &text(&next_config),
        ]));
        assert_eq!(service_result["version"], 4);
        assert_eq!(service_result["source_fenced"], false);
        assert_eq!(service_result["activated"], false);
        assert!(transform::check(&f.installation, &service.root, &permit_hash).is_ok());
        let before_db = rusqlite::Connection::open(&f.database).unwrap();
        let after_db = rusqlite::Connection::open(service.root.join("store.sqlite")).unwrap();
        let rows = |db: &rusqlite::Connection, query: &str| {
            let mut statement = db.prepare(query).unwrap();
            let columns = statement.column_count();
            statement
                .query_map([], |row| {
                    (0..columns)
                        .map(|column| row.get::<_, rusqlite::types::Value>(column))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        for table in [
            "keys",
            "storage_policy",
            "record_inventory",
            "unseal_key_usage",
            "identity_denials",
            "profiles",
            "audit",
        ] {
            let query = format!("SELECT * FROM {table} ORDER BY 1,2");
            let before = rows(&before_db, &query);
            if table == "keys" {
                assert_eq!(before.len(), 1);
            }
            if table == "identity_denials" {
                assert_eq!(before.len(), 2);
            }
            assert_eq!(before, rows(&after_db, &query), "changed preserved {table}");
        }
        assert_eq!(
            rows(&before_db, "SELECT receipt FROM audit_delivery_cursor"),
            rows(&after_db, "SELECT receipt FROM audit_delivery_cursor")
        );
        drop(before_db);
        drop(after_db);
        // A successor may sign state, but cannot move this checkpoint's sequence.
        let service_db_path = service.root.join("store.sqlite");
        let service_manifest_path = service.root.join("manifest.json");
        let service_marker_path = service.root.join(".keyloom-staging");
        let saved_service = fs::read(&service_db_path).unwrap();
        let saved_service_manifest = fs::read(&service_manifest_path).unwrap();
        let saved_service_marker = fs::read(&service_marker_path).unwrap();
        let db = rusqlite::Connection::open(&service_db_path).unwrap();
        let encoded: String = db
            .query_row(
                "SELECT head FROM logical_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut head: Value = serde_json::from_str(&encoded).unwrap();
        let sequence = head["sequence"].as_u64().unwrap() + 1;
        head["sequence"] = json!(sequence);
        let frame = serde_json::to_vec(&(
            "keyloom:logical-state-head:v1",
            &head["version"],
            &head["scope"],
            &head["database_id"],
            sequence,
            &head["digest"],
            &head["previous_digest"],
        ))
        .unwrap();
        head["proof"] = serde_json::to_value(
            next.sign(
                pqc_service::integrity::Purpose::StateManifest,
                sequence,
                &frame,
            )
            .unwrap(),
        )
        .unwrap();
        db.execute(
            "UPDATE logical_state SET head=?1 WHERE singleton=1",
            [serde_json::to_string(&head).unwrap()],
        )
        .unwrap();
        drop(db);
        let changed_service = fs::read(&service_db_path).unwrap();
        let mut manifest: TransformedManifest =
            serde_json::from_slice(&saved_service_manifest).unwrap();
        let receipt = &mut manifest.receipt;
        receipt.payloads[1].bytes = changed_service.len() as u64;
        receipt.payloads[1].sha384 = fingerprint(&changed_service);
        let frame = serde_json::to_vec(&(
            "keyloom:component-transformation-receipt:v4",
            4,
            &receipt.component,
            receipt.epoch,
            &receipt.plan_sha384,
            &receipt.preservation,
            &receipt.payloads,
        ))
        .unwrap();
        receipt.proof = next
            .sign(
                pqc_service::integrity::Purpose::TrustTransition,
                receipt.epoch,
                &frame,
            )
            .unwrap();
        let mut marker: Value = serde_json::from_slice(&saved_service_marker).unwrap();
        marker["receipt_sha384"] = json!(fingerprint(&serde_json::to_vec(&receipt).unwrap()));
        fs::write(
            &service_manifest_path,
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(&service_marker_path, serde_json::to_vec(&marker).unwrap()).unwrap();
        assert_eq!(
            transform::check(&f.installation, &service.root, &permit_hash).err(),
            Some("service transformation changed logical checkpoint semantics")
        );
        fs::write(&service_db_path, &saved_service).unwrap();
        fs::write(&service_manifest_path, &saved_service_manifest).unwrap();
        fs::write(&service_marker_path, &saved_service_marker).unwrap();
        assert!(transform::check(&f.installation, &service.root, &permit_hash).is_ok());
        let receiver_component = transform::Component {
            kind: transform::Kind::Receiver,
            scope: f.receiver.scope().into(),
            node_id: f.receiver.node_id(),
        };
        let receiver_output = permit
            .plan
            .outputs
            .iter()
            .find(|o| o.component == receiver_component)
            .unwrap();
        assert!(permit
            .transform_receiver(&f.installation, &receiver_component, &f.receiver)
            .is_err());
        assert!(permit
            .transform_receiver(&f.installation, &component, &next_receiver)
            .is_err());
        assert!(prep::Draft::create(&f.installation, permit.clone()).is_err());
        let receiver_result = success(run(&[
            "machine-rollover-transform-receiver",
            &installation_path,
            &text(&permit_file),
            &text(&next_receiver_config),
        ]));
        assert_eq!(receiver_result["version"], 4);
        assert_eq!(receiver_result["source_freshness_verified"], true);
        assert_eq!(receiver_result["source_fenced"], false);
        assert_eq!(receiver_result["activated"], false);
        let service_guard: pqc_service::admission::Guard =
            serde_json::from_slice(&fs::read(service.root.join("store.admission.json")).unwrap())
                .unwrap();
        assert_eq!(
            service_guard.content.phase,
            pqc_service::admission::Phase::Staged
        );
        assert_eq!(
            service_guard.content.operation_sha384.as_deref(),
            Some(permit_hash.as_str())
        );
        for root in [&service.root, &output.root, &receiver_output.root] {
            let marker = root.join(".keyloom-staging");
            let saved = fs::read(&marker).unwrap();
            fs::remove_file(&marker).unwrap();
            if root == &service.root {
                assert_eq!(
                    Store::sealed_with_cipher(
                        &root.join("store.sqlite"),
                        &f.registry,
                        cipher,
                        next.clone()
                    )
                    .err(),
                    Some("component admission is not active")
                );
            } else if root == &output.root {
                let mut target = descriptor.clone();
                target.directory = root.clone();
                assert_eq!(
                    LocalOutbox::open(
                        &target,
                        next.clone(),
                        cipher,
                        Some((next_receiver.verifier(), archive_id))
                    )
                    .err(),
                    Some("component admission is not active")
                );
            } else {
                assert_eq!(
                    Receiver::open_with_retention(
                        &root.join("archive.sqlite"),
                        next_receiver.clone(),
                        next.verifier().clone(),
                        serde_json::from_value(receiver_config["limits"].clone()).unwrap(),
                        serde_json::from_value(receiver_config["retention"].clone()).unwrap()
                    )
                    .err(),
                    Some("component admission is not active")
                );
            }
            write_private_bytes(&marker, &saved);
        }
        let after_db =
            rusqlite::Connection::open(receiver_output.root.join("archive.sqlite")).unwrap();
        let after_head: String = after_db
            .query_row(
                "SELECT head FROM receiver_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let after_head: Value = serde_json::from_str(&after_head).unwrap();
        for field in ["records", "envelope_bytes", "digest", "continuity"] {
            assert_eq!(before_archive[field], after_head[field]);
        }
        for field in [
            "version",
            "receiver_scope",
            "receiver_node",
            "source_scope",
            "database_id",
            "limits",
            "retention",
            "recipient_id",
        ] {
            assert_eq!(before_archive["anchor"][field], after_head["anchor"][field]);
        }
        assert_eq!(
            after_head["counter"].as_u64().unwrap(),
            before_archive["counter"].as_u64().unwrap() + 1
        );
        assert_eq!(
            after_head["anchor"]["source_trust_sha384"],
            next.verifier().trust_digest()
        );
        assert_eq!(
            after_head["anchor"]["receiver_trust_sha384"],
            next_receiver.verifier().trust_digest()
        );
        let before_db = rusqlite::Connection::open(&archive_path).unwrap();
        let rows = |db: &rusqlite::Connection| -> Vec<(i64, String, String)> {
            db.prepare(
                "SELECT record_index,envelope,first_request FROM received ORDER BY record_index",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        assert_eq!(rows(&before_db), rows(&after_db));
        drop(before_db);
        drop(after_db);
        assert!(transform::check(&f.installation, &receiver_output.root, &permit_hash).is_ok());
        assert_receiver_preservation_rejects_resigned_changes(
            &f.installation,
            &receiver_output.root,
            &permit_hash,
            &next_receiver,
            retaining,
        );
        assert_eq!(
            Receiver::open_with_retention(
                &receiver_output.root.join("archive.sqlite"),
                next_receiver.clone(),
                next.verifier().clone(),
                serde_json::from_value(receiver_config["limits"].clone()).unwrap(),
                serde_json::from_value(receiver_config["retention"].clone()).unwrap()
            )
            .err(),
            Some("quarantined staging paths cannot serve live state")
        );
        assert!(!run(&[
            "machine-rollover-transform-receiver",
            &installation_path,
            &text(&permit_file),
            &text(&next_receiver_config)
        ])
        .status
        .success());
        let held = fs::File::open(service.root.join(".keyloom-staging")).unwrap();
        fs2::FileExt::lock_exclusive(&held).unwrap();
        assert!(prep::Draft::create(&f.installation, permit.clone()).is_err());
        fs2::FileExt::unlock(&held).unwrap();
        let draft_file = f.root.path().join("prepared-graph-draft.json");
        let draft_path = text(&draft_file);
        let draft_result = success(run(&[
            "machine-rollover-prepare-plan",
            &installation_path,
            &text(&permit_file),
            &draft_path,
        ]));
        let draft = prep::Draft::load(&draft_file).unwrap();
        assert_eq!(draft_result["draft_sha384"], draft.fingerprint().unwrap());
        assert_eq!(draft.evidence.components.len(), 3);
        assert!(draft.evidence.common_checkpoints.is_empty());
        let mut prepared_approvals = Vec::new();
        for (i, (config, role)) in [
            (&old_source_config, "previous-approval"),
            (&next_config, "successor-possession"),
            (&old_receiver_config, "previous-approval"),
            (&next_receiver_config, "successor-possession"),
        ]
        .into_iter()
        .enumerate()
        {
            let path = f.root.path().join(format!("prepared-approval-{i}.json"));
            success(run(&[
                "machine-rollover-prepare-approve",
                &installation_path,
                &draft_path,
                &text(config),
                role,
                &text(&path),
            ]));
            prepared_approvals.push(text(&path));
        }
        let prepared_file = f.root.path().join("prepared-graph.json");
        let prepared_path = text(&prepared_file);
        let mut prepare_args = vec![
            "machine-rollover-prepare-finish",
            &installation_path,
            &draft_path,
            &prepared_path,
        ];
        prepare_args.extend(prepared_approvals[..3].iter().map(String::as_str));
        assert!(!run(&prepare_args).status.success());
        assert!(!prepared_file.exists());
        prepare_args.push(&prepared_approvals[3]);
        let occupied_file = f.root.path().join("occupied-prepared.json");
        fs::write(&occupied_file, b"incomplete preparation").unwrap();
        fs::set_permissions(&occupied_file, fs::Permissions::from_mode(0o600)).unwrap();
        let occupied_path = text(&occupied_file);
        let mut conflicting_args = prepare_args.clone();
        conflicting_args[3] = &occupied_path;
        assert!(!run(&conflicting_args).status.success());
        assert_eq!(fs::read(&occupied_file).unwrap(), b"incomplete preparation");
        let prepared_result = success(run(&prepare_args));
        assert_eq!(prepared_result["source_freshness_verified"], true);
        assert_eq!(prepared_result["source_fenced"], false);
        assert_eq!(prepared_result["activated"], false);
        assert_eq!(prepared_result["runtime_configuration_generated"], false);
        assert_eq!(
            prepared_result["phase"],
            "prepared-artifact-graph-not-retired"
        );
        let prepared = prep::Prepared::load(&prepared_file).unwrap();
        let prepared_hash = prepared.fingerprint().unwrap();
        let prepared_bytes = fs::read(&prepared_file).unwrap();
        let mut reordered_args = prepare_args[..4].to_vec();
        reordered_args.extend(prepared_approvals.iter().rev().map(String::as_str));
        let retried = success(run(&reordered_args));
        assert_eq!(retried["source_freshness_verified"], false);
        assert_eq!(fs::read(&prepared_file).unwrap(), prepared_bytes);
        let checked = success(run(&[
            "machine-rollover-prepare-check",
            &installation_path,
            &prepared_path,
            &prepared_hash,
        ]));
        assert_eq!(checked["source_freshness_verified"], false);
        assert!(!run(&[
            "machine-rollover-prepare-check",
            &installation_path,
            &prepared_path,
            &"0".repeat(96)
        ])
        .status
        .success());
        let mut conflicting_draft = prepared.draft.clone();
        conflicting_draft.observed_at += 1;
        assert!(prep::Prepared::finish(
            &f.installation,
            conflicting_draft,
            prepared.approvals.clone(),
            &prepared_file
        )
        .is_err());
        assert_eq!(fs::read(&prepared_file).unwrap(), prepared_bytes);
        let mut duplicate = prepared.clone();
        duplicate.approvals.push(duplicate.approvals[0].clone());
        assert!(duplicate
            .check(&f.installation, &duplicate.fingerprint().unwrap())
            .is_err());
        let mut altered = prepared.clone();
        altered.draft.evidence.authorities[0].successor_sha384 = "0".repeat(96);
        assert!(altered
            .check(&f.installation, &altered.fingerprint().unwrap())
            .is_err());
        let mut cross_domain = prepared.clone();
        let approval = cross_domain
            .approvals
            .iter_mut()
            .find(|a| a.scope == f.source.scope() && a.role == ApprovalRole::PreviousApproval)
            .unwrap();
        let wrong_frame = serde_json::to_vec(&(
            "keyloom:component-transformation-plan:v4",
            4,
            &approval.draft_sha384,
            &approval.scope,
            approval.epoch,
            approval.role,
            approval.observed_at,
        ))
        .unwrap();
        approval.proof = f
            .source
            .sign(
                pqc_service::integrity::Purpose::TrustTransition,
                approval.epoch,
                &wrong_frame,
            )
            .unwrap();
        assert!(cross_domain
            .check(&f.installation, &cross_domain.fingerprint().unwrap())
            .is_err());
        let forbidden_record = f.database.parent().unwrap().join("forbidden-prepared.json");
        assert!(prep::Prepared::finish(
            &f.installation,
            prepared.draft.clone(),
            prepared.approvals.clone(),
            &forbidden_record
        )
        .is_err());
        assert!(!forbidden_record.exists());
        // Bit-identical files in a replaced directory are not the approved root.
        let held_output = service.root.with_extension("held-original");
        fs::rename(&service.root, &held_output).unwrap();
        fs::create_dir(&service.root).unwrap();
        fs::set_permissions(&service.root, fs::Permissions::from_mode(0o700)).unwrap();
        for entry in fs::read_dir(&held_output).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), service.root.join(entry.file_name())).unwrap();
        }
        assert_eq!(
            prepared.check(&f.installation, &prepared_hash).err(),
            Some("prepared graph differs from approved draft")
        );
        fs::remove_dir_all(&service.root).unwrap();
        fs::rename(&held_output, &service.root).unwrap();
        assert!(prepared.check(&f.installation, &prepared_hash).is_ok());
        fs::write(output.root.join("unexpected"), b"not authorized").unwrap();
        assert!(transform::check(&f.installation, &output.root, &permit_hash).is_err());
        assert!(prepared.check(&f.installation, &prepared_hash).is_err());
        fs::remove_file(output.root.join("unexpected")).unwrap();
        for (path, bytes) in &original {
            assert_eq!(fs::read(path).unwrap(), *bytes);
        }
        let source_dir = f.database.parent().unwrap();
        let receiver_dir = archive_path.parent().unwrap();
        fs::rename(source_dir, f.root.path().join("source-held")).unwrap();
        fs::rename(receiver_dir, f.root.path().join("receiver-held")).unwrap();
        success(run(&check_args));
        success(run(&[
            "machine-rollover-prepare-check",
            &installation_path,
            &prepared_path,
            &prepared_hash,
        ]));
        assert!(prep::Draft::create(&f.installation, permit.clone()).is_err());
        let retried = success(run(&prepare_args));
        assert_eq!(retried["source_freshness_verified"], false);
        assert_eq!(fs::read(&prepared_file).unwrap(), prepared_bytes);
        success(run(&[
            "machine-rollover-transform-check",
            &installation_path,
            &text(&receiver_output.root),
            &permit_hash,
        ]));
        fs::rename(f.root.path().join("source-held"), source_dir).unwrap();
        fs::rename(f.root.path().join("receiver-held"), receiver_dir).unwrap();
        assert!(transform::check(&f.installation, &output.root, &permit_hash).is_ok());
    }
}

fn assert_receiver_preservation_rejects_resigned_changes(
    installation: &Installation,
    root: &Path,
    permit_sha384: &str,
    signer: &Identity,
    pruning: bool,
) {
    use pqc_service::integrity::{inspection::transformation as transform, Purpose};
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Head {
        anchor: Box<serde_json::value::RawValue>,
        counter: u64,
        records: u64,
        envelope_bytes: u64,
        digest: String,
        continuity: Box<serde_json::value::RawValue>,
        proof: pqc_service::integrity::Proof,
    }
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Manifest {
        version: u32,
        permit: transform::Permit,
        receipt: transform::Receipt,
    }
    let path = root.join("archive.sqlite");
    let manifest_path = root.join("manifest.json");
    let marker_path = root.join(".keyloom-staging");
    let saved_image = fs::read(&path).unwrap();
    let saved_manifest = fs::read(&manifest_path).unwrap();
    let saved_marker = fs::read(&marker_path).unwrap();
    for history in if pruning {
        vec![false, true]
    } else {
        vec![false]
    } {
        let db = rusqlite::Connection::open(&path).unwrap();
        let encoded: String = db
            .query_row(
                "SELECT head FROM receiver_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let schema = |name: &str| {
            db.query_row(
                "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?1",
                [name],
                |r| r.get::<_, String>(0),
            )
            .unwrap()
        };
        let schema_sha384 = fingerprint(
            format!("{};\n{};", schema("receiver_state"), schema("received")).as_bytes(),
        );
        let mut head: Head = serde_json::from_str(&encoded).unwrap();
        let frame = |h: &Head| {
            serde_json::to_vec(&(
                "keyloom:audit-archive-head:v3",
                &h.anchor,
                h.counter,
                h.records,
                h.envelope_bytes,
                &h.digest,
                &h.continuity,
                &schema_sha384,
            ))
            .unwrap()
        };
        signer
            .verifier()
            .verify_current(
                Purpose::AuditReceiverState,
                head.counter,
                &frame(&head),
                &head.proof,
            )
            .unwrap();
        if history {
            let continuity: Value = serde_json::from_str(head.continuity.get()).unwrap();
            let previous = continuity["last_prune"]["previous_head_sha384"]
                .as_str()
                .unwrap();
            let altered = "a".repeat(96);
            assert_ne!(previous, altered);
            head.continuity = serde_json::value::RawValue::from_string(
                head.continuity.get().replacen(previous, &altered, 1),
            )
            .unwrap();
        } else {
            head.counter += 1;
        }
        head.proof = signer
            .sign(Purpose::AuditReceiverState, head.counter, &frame(&head))
            .unwrap();
        signer
            .verifier()
            .verify_current(
                Purpose::AuditReceiverState,
                head.counter,
                &frame(&head),
                &head.proof,
            )
            .unwrap();
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON")
            .unwrap();
        db.execute(
            "UPDATE receiver_state SET head=?1 WHERE singleton=1",
            [serde_json::to_string(&head).unwrap()],
        )
        .unwrap();
        drop(db);
        let image = fs::read(&path).unwrap();
        let mut manifest: Manifest = serde_json::from_slice(&saved_manifest).unwrap();
        let receipt = &mut manifest.receipt;
        receipt.payloads[1].bytes = image.len() as u64;
        receipt.payloads[1].sha384 = fingerprint(&image);
        let receipt_frame = serde_json::to_vec(&(
            "keyloom:component-transformation-receipt:v4",
            4,
            &receipt.component,
            receipt.epoch,
            &receipt.plan_sha384,
            &receipt.preservation,
            &receipt.payloads,
        ))
        .unwrap();
        receipt.proof = signer
            .sign(Purpose::TrustTransition, receipt.epoch, &receipt_frame)
            .unwrap();
        signer
            .verifier()
            .verify_current(
                Purpose::TrustTransition,
                receipt.epoch,
                &receipt_frame,
                &receipt.proof,
            )
            .unwrap();
        let mut marker: Value = serde_json::from_slice(&saved_marker).unwrap();
        marker["receipt_sha384"] = json!(fingerprint(&serde_json::to_vec(&receipt).unwrap()));
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::write(&marker_path, serde_json::to_vec(&marker).unwrap()).unwrap();
        assert_eq!(
            transform::check(installation, root, permit_sha384).err(),
            Some("receiver rollover changed preserved archive state")
        );
        fs::write(&path, &saved_image).unwrap();
        fs::write(&manifest_path, &saved_manifest).unwrap();
        fs::write(&marker_path, &saved_marker).unwrap();
        assert!(transform::check(installation, root, permit_sha384).is_ok());
    }
}

fn quiescence_fixture(
    cipher: StorageCipher,
) -> (
    Fixture,
    pqc_service::integrity::inspection::transformation::preparation::Prepared,
    Arc<Identity>,
    Arc<Identity>,
) {
    use pqc_service::integrity::{
        inspection::{staging, transformation as tx, witness},
        rollover::ApprovalRole,
    };
    let mut f = Fixture::new(cipher);
    fs::copy(&f.database, f.root.path().join("q-prior-signed.sqlite")).unwrap();
    let store = Store::open_with_cipher(
        &f.database,
        zeroize::Zeroizing::new([91; 32]),
        &f.registry,
        cipher,
        f.source.clone(),
    )
    .unwrap();
    let profile = f.registry.get("document-signing", 2).unwrap().clone();
    let (public, secret) = pqc_service::crypto::generate(&profile.algorithm).unwrap();
    store
        .insert(
            pqc_service::store::KeyMetadata {
                id: "e".repeat(32),
                tenant: "tenant".into(),
                profile,
                public_key: public,
                created_at: 17,
                replaces: None,
            },
            &secret,
        )
        .unwrap();
    store.disable("tenant", &"e".repeat(32)).unwrap();
    drop(store);
    let boundaries = f.installation.inspect().unwrap().inspection.boundaries;
    let (next, _, bundle) = candidate_for(
        f.root.path(),
        &f.installation.scopes[0],
        &f.source,
        &f.source_config,
        "q-source",
        &boundaries,
    );
    f.installation.scopes[0].successor_bundle_file = Some(bundle);
    let (receiver, _, bundle) = candidate_for(
        f.root.path(),
        &f.installation.scopes[1],
        &f.receiver,
        &f.receiver_config,
        "q-receiver",
        &boundaries,
    );
    f.installation.scopes[1].successor_bundle_file = Some(bundle);
    let signers = [
        (&*f.source, ApprovalRole::PreviousApproval),
        (&*next, ApprovalRole::SuccessorPossession),
        (&*f.receiver, ApprovalRole::PreviousApproval),
        (&*receiver, ApprovalRole::SuccessorPossession),
    ];
    let intent = witness::Intent::create(&f.installation, 1800).unwrap();
    let receipts = signers
        .iter()
        .map(|(signer, role)| {
            witness::Receipt::issue(&f.installation, &intent, signer, *role).unwrap()
        })
        .collect();
    let witnessed = witness::WitnessSet::collect(&f.installation, intent, receipts).unwrap();
    let capture_root = f.root.path().join("q-capture");
    let plan = staging::Plan::create(&f.installation, witnessed, &capture_root).unwrap();
    let approvals = signers
        .iter()
        .map(|(signer, role)| {
            staging::Approval::issue(&f.installation, &plan, signer, *role).unwrap()
        })
        .collect();
    let capture = staging::Permit::collect(&f.installation, plan, approvals).unwrap();
    capture.copy_quarantined(&f.installation).unwrap();
    let report = f.installation.inspect().unwrap();
    let parent = f.root.path().join("q-outputs");
    fs::create_dir(&parent).unwrap();
    let components = report
        .derived_plan
        .artifacts
        .iter()
        .enumerate()
        .map(|(index, artifact)| {
            let (kind, scope, node_id) = match artifact {
                pqc_service::integrity::inspection::Artifact::Service {
                    scope, node_id, ..
                } => (tx::Kind::Service, scope.clone(), *node_id),
                pqc_service::integrity::inspection::Artifact::LocalAudit {
                    scope, node_id, ..
                } => (tx::Kind::LocalAudit, scope.clone(), *node_id),
                pqc_service::integrity::inspection::Artifact::Receiver {
                    receiver_scope,
                    receiver_node,
                    ..
                } => (tx::Kind::Receiver, receiver_scope.clone(), *receiver_node),
            };
            tx::RequestedOutput {
                component: tx::Component {
                    kind,
                    scope,
                    node_id,
                },
                root: parent.join(format!("component-{index}")),
            }
        })
        .collect();
    let plan = tx::Plan::create(
        &f.installation,
        &capture_root,
        &capture.fingerprint().unwrap(),
        tx::Outputs {
            version: 1,
            components,
        },
    )
    .unwrap();
    let approvals = signers
        .iter()
        .map(|(signer, role)| tx::Approval::issue(&f.installation, &plan, signer, *role).unwrap())
        .collect();
    let permit = tx::Permit::collect(&f.installation, plan, approvals).unwrap();
    for output in &permit.plan.outputs {
        match output.component.kind {
            tx::Kind::Service => {
                permit
                    .transform_service(&f.installation, &output.component, &next)
                    .unwrap();
            }
            tx::Kind::LocalAudit => {
                permit
                    .transform_local(&f.installation, &output.component, &next)
                    .unwrap();
            }
            tx::Kind::Receiver => {
                permit
                    .transform_receiver(&f.installation, &output.component, &receiver)
                    .unwrap();
            }
        }
    }
    let draft = tx::preparation::Draft::create(&f.installation, permit).unwrap();
    let approvals = signers
        .iter()
        .map(|(signer, role)| {
            tx::preparation::Approval::issue(&f.installation, &draft, signer, *role).unwrap()
        })
        .collect();
    let prepared = f.root.path().join("q-prepared.json");
    tx::preparation::Prepared::finish(&f.installation, draft, approvals, &prepared).unwrap();
    let prepared = tx::preparation::Prepared::load(&prepared).unwrap();
    (f, prepared, next, receiver)
}

fn proposed_successor_installation(
    f: &Fixture,
    prepared: &pqc_service::integrity::inspection::transformation::preparation::Prepared,
) -> Installation {
    use pqc_service::integrity::inspection::transformation::Kind;
    let root = f.root.path().join("successor-settings");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let output = |kind: Kind| {
        prepared
            .draft
            .evidence
            .components
            .iter()
            .find(|e| e.component.kind == kind)
            .unwrap()
            .directory
            .path
            .clone()
    };
    let mut source: Value = serde_json::from_slice(
        &fs::read(f.root.path().join("q-source-candidate-config.json")).unwrap(),
    )
    .unwrap();
    let mut receiver: Value = serde_json::from_slice(
        &fs::read(f.root.path().join("q-receiver-candidate-config.json")).unwrap(),
    )
    .unwrap();
    let credentials = f.root.path().join("local-credentials");
    source["secret_key_file"] = json!(credentials.join("source-signing.json"));
    receiver["secret_key_file"] = json!(credentials.join("receiver-signing.json"));
    let mut publisher: Value = serde_json::from_slice(&fs::read(&f.publisher).unwrap()).unwrap();
    publisher["receiver"]["trusted_keys_file"] = receiver["trusted_keys_file"].clone();
    publisher["transport"]["private_key_file"] = json!(credentials.join("publisher-tls.key"));
    let publisher_path = root.join("publisher.json");
    write(&publisher_path, &publisher);
    let mut local: Value = serde_json::from_slice(&fs::read(&f.local).unwrap()).unwrap();
    local["directory"] = json!(output(Kind::LocalAudit));
    let local_path = root.join("local.json");
    write(&local_path, &local);
    let identity_path = root.join("identity.json");
    fs::copy(
        Path::new(f.service["identity_file"].as_str().unwrap()),
        &identity_path,
    )
    .unwrap();
    let mut service = f.service.clone();
    service["database"] = json!(output(Kind::Service).join("store.sqlite"));
    service["socket"] = json!(f.root.path().join("next-runtime/api.sock"));
    service["operator_socket"] = json!(f.root.path().join("next-runtime/operator.sock"));
    service["integrity"] = source.clone();
    service["identity_file"] = json!(identity_path);
    service["audit_delivery_file"] = json!(publisher_path);
    service["local_audit_file"] = json!(local_path);
    let service_path = root.join("service.json");
    write(&service_path, &service);
    let mut archive: Value =
        serde_json::from_slice(&fs::read(&f.installation.receivers[0].file).unwrap()).unwrap();
    archive["identity"] = receiver;
    archive["transport"]["private_key_file"] = json!(credentials.join("receiver-tls.key"));
    archive["producers"]["trusted_keys_file"] = source["trusted_keys_file"].clone();
    archive["database"] = json!(output(Kind::Receiver).join("archive.sqlite"));
    let archive_path = root.join("receiver.json");
    write(&archive_path, &archive);
    let mut proposed = f.installation.clone();
    for scope in &mut proposed.scopes {
        scope.bundle_file = scope.successor_bundle_file.take().unwrap();
    }
    proposed.services = vec![pin(&service_path)];
    proposed.receivers = vec![pin(&archive_path)];
    proposed
}

#[test]
fn successor_configuration_generation_uses_capture_without_private_keys() {
    use pqc_service::integrity::inspection::transformation::{
        preparation::successor_configuration::generation::{Credentials, Request},
        Kind,
    };
    let text = |p: &Path| p.to_str().unwrap().to_owned();
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        eprintln!("successor generation workflow starting: {cipher:?}");
        let (f, prepared, _, _) = quiescence_fixture(cipher);
        let private = f.root.path().join("planned-private");
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        let canary = b"disposable-private-canary-not-valid-key-material";
        let credentials = prepared
            .draft
            .evidence
            .components
            .iter()
            .filter(|c| c.component.kind != Kind::LocalAudit)
            .enumerate()
            .map(|(index, c)| {
                let signing = private.join(format!("signing-{index}.json"));
                let tls = private.join(format!("tls-{index}.key"));
                write_private_bytes(&signing, canary);
                write_private_bytes(&tls, canary);
                let service = c.component.kind == Kind::Service;
                Credentials {
                    component: c.component.clone(),
                    signing_key_file: signing,
                    socket: service.then(|| f.root.path().join("next-runtime/api.sock")),
                    operator_socket: service
                        .then(|| f.root.path().join("next-runtime/operator.sock")),
                    raft_private_key_file: None,
                    publisher_private_key_file: service.then(|| tls.clone()),
                    receiver_private_key_file: (!service).then_some(tls),
                }
            })
            .collect();
        let request = Request {
            version: 1,
            credentials,
        };
        let original_file = f.root.path().join("generation-original.json");
        let request_file = f.root.path().join("generation-references.json");
        write(
            &original_file,
            &serde_json::to_value(&f.installation).unwrap(),
        );
        write(&request_file, &serde_json::to_value(&request).unwrap());
        let fingerprint = prepared.fingerprint().unwrap();
        let bad_root = f.root.path().join("refused-settings");
        assert!(prepared
            .generate_successor_configuration(&f.installation, &"f".repeat(96), &request, &bad_root)
            .is_err());
        assert!(!bad_root.exists());
        let mut bad = request.clone();
        bad.credentials.pop();
        assert!(prepared
            .generate_successor_configuration(&f.installation, &fingerprint, &bad, &bad_root)
            .is_err());
        assert!(!bad_root.exists());
        bad = request.clone();
        bad.credentials.push(bad.credentials[0].clone());
        assert!(prepared
            .generate_successor_configuration(&f.installation, &fingerprint, &bad, &bad_root)
            .is_err());
        assert!(!bad_root.exists());
        bad = request.clone();
        bad.credentials[0].signing_key_file = bad_root.join("future-key.json");
        assert!(prepared
            .generate_successor_configuration(&f.installation, &fingerprint, &bad, &bad_root)
            .is_err());
        assert!(!bad_root.exists());
        bad = request.clone();
        bad.credentials[0].signing_key_file = f.database.parent().unwrap().join("future-key.json");
        assert!(prepared
            .generate_successor_configuration(&f.installation, &fingerprint, &bad, &bad_root)
            .is_err());
        assert!(!bad_root.exists());
        let mut unknown = serde_json::to_value(&request).unwrap();
        unknown["credentials"][0]["secret_material"] = json!("refused");
        assert!(serde_json::from_value::<Request>(unknown).is_err());

        let before = hashes(f.root.path());
        let output = f.root.path().join("generated-settings");
        let generated = quiescence_command(&[
            "machine-rollover-successor-config-generate".into(),
            text(&original_file),
            text(&f.root.path().join("q-prepared.json")),
            fingerprint.clone(),
            text(&request_file),
            text(&output),
        ]);
        assert_eq!(generated["configuration_generated"], true);
        for field in [
            "public_configuration_checked",
            "private_credentials_verified",
            "ready",
            "activated",
        ] {
            assert_eq!(generated[field], false);
        }
        let installation_file = PathBuf::from(generated["installation"].as_str().unwrap());
        let generated_root = installation_file.parent().unwrap();
        assert_eq!(
            fs::metadata(generated_root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for entry in fs::read_dir(generated_root).unwrap() {
            let path = entry.unwrap().path();
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(!fs::read(&path)
                .unwrap()
                .windows(canary.len())
                .any(|w| w == canary));
        }
        let proposed = Installation::load(&installation_file).unwrap();
        let service: Value =
            serde_json::from_slice(&fs::read(&proposed.services[0].file).unwrap()).unwrap();
        assert_eq!(
            fs::read(service["identity_file"].as_str().unwrap()).unwrap(),
            fs::read(f.service["identity_file"].as_str().unwrap()).unwrap()
        );
        assert_eq!(service["registry"], f.service["registry"]);
        assert_eq!(
            generated["external_public_files"].as_array().unwrap().len(),
            1
        );
        for dependency in generated["external_public_files"].as_array().unwrap() {
            assert_eq!(
                fs::read(dependency["logical_path"].as_str().unwrap()).unwrap(),
                fs::read(dependency["content_file"].as_str().unwrap()).unwrap()
            );
        }
        let checked = prepared
            .inspect_successor_configuration(&f.installation, &proposed, &fingerprint)
            .unwrap();
        assert!(!checked.ready && !checked.activated && !checked.private_credentials_verified);
        assert!(proposed.inspect().is_err());
        let generated_before = hashes(generated_root);
        let repeated = prepared
            .generate_successor_configuration(&f.installation, &fingerprint, &request, &output)
            .unwrap();
        assert!(repeated.reconciled_existing);
        assert_eq!(generated["manifest_sha384"], repeated.manifest_sha384);
        assert_eq!(generated_before, hashes(generated_root));
        let extra = generated_root.join("unexpected.json");
        write_private_bytes(&extra, b"retained unexpected settings");
        let conflict = hashes(generated_root);
        assert!(prepared
            .generate_successor_configuration(&f.installation, &fingerprint, &request, &output)
            .is_err());
        assert_eq!(conflict, hashes(generated_root));
        let partial = f.root.path().join("partial-settings");
        fs::create_dir(&partial).unwrap();
        fs::set_permissions(&partial, fs::Permissions::from_mode(0o700)).unwrap();
        write_private_bytes(
            &partial.join("retained.json"),
            b"retained incomplete output",
        );
        let retained = hashes(&partial);
        assert!(prepared
            .generate_successor_configuration(&f.installation, &fingerprint, &request, &partial)
            .is_err());
        assert_eq!(retained, hashes(&partial));
        let after = hashes(f.root.path());
        for (path, hash) in before {
            assert_eq!(after.get(&path), Some(&hash));
        }
    }
}

#[test]
fn successor_public_configuration_inspection_preserves_quarantine_and_policy() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        eprintln!("successor configuration workflow starting: {cipher:?}");
        let (f, prepared, next, _) = quiescence_fixture(cipher);
        let proposed = proposed_successor_installation(&f, &prepared);
        let fingerprint = prepared.fingerprint().unwrap();
        let original_installation = f.root.path().join("successor-original-installation.json");
        let proposed_installation = f.root.path().join("successor-proposed-installation.json");
        write(
            &original_installation,
            &serde_json::to_value(&f.installation).unwrap(),
        );
        write(
            &proposed_installation,
            &serde_json::to_value(&proposed).unwrap(),
        );
        let before = hashes(f.root.path());
        let checked = prepared
            .inspect_successor_configuration(&f.installation, &proposed, &fingerprint)
            .expect(
                "exact relocated successor configuration must pass without private credentials",
            );
        assert!(!checked.private_credentials_verified && !checked.ready && !checked.activated);
        assert_eq!(checked.configuration.derived_plan.artifacts.len(), 3);
        assert_eq!(
            before,
            hashes(f.root.path()),
            "inspection must not write any input"
        );
        assert!(
            proposed.inspect().is_err(),
            "ordinary inspection still rejects staged guards"
        );
        let service_config: Value =
            serde_json::from_slice(&fs::read(&proposed.services[0].file).unwrap()).unwrap();
        let staged_database = PathBuf::from(service_config["database"].as_str().unwrap());
        assert!(
            Store::sealed_with_cipher(&staged_database, &f.registry, cipher, next).is_err(),
            "runtime startup must still refuse the inspected staged store"
        );
        let text = |path: &Path| path.to_str().unwrap().to_owned();
        let cli = quiescence_command(&[
            "machine-rollover-successor-config-check".into(),
            text(&original_installation),
            text(&f.root.path().join("q-prepared.json")),
            fingerprint.clone(),
            text(&proposed_installation),
        ]);
        assert_eq!(cli["prepared_sha384"], fingerprint);
        assert_eq!(cli["private_credentials_verified"], false);
        assert_eq!(cli["ready"], false);
        assert_eq!(cli["activated"], false);
        assert!(prepared
            .inspect_successor_configuration(&f.installation, &proposed, &"a".repeat(96))
            .is_err());

        let service_path = &proposed.services[0].file;
        let original_service = fs::read(service_path).unwrap();
        let mut service: Value = serde_json::from_slice(&original_service).unwrap();
        service["database"] = json!(f.root.path().join("unapproved-missing/store.sqlite"));
        write(service_path, &service);
        let mut changed = proposed.clone();
        changed.services[0] = pin(service_path);
        let error = prepared
            .inspect_successor_configuration(&f.installation, &changed, &fingerprint)
            .err()
            .expect("redirected data path must fail");
        assert_eq!(
            error,
            "successor data path differs from exact prepared component root"
        );
        fs::write(service_path, &original_service).unwrap();

        let mut omitted: Value = serde_json::from_slice(&original_service).unwrap();
        omitted["local_audit_file"] = Value::Null;
        write(service_path, &omitted);
        changed.services[0] = pin(service_path);
        assert_eq!(
            prepared
                .inspect_successor_configuration(&f.installation, &changed, &fingerprint)
                .err()
                .unwrap(),
            "successor configuration does not cover the complete prepared roster"
        );
        fs::write(service_path, &original_service).unwrap();

        let mut policy: Value = serde_json::from_slice(&original_service).unwrap();
        policy["clients"][0]["requests_per_minute"] = json!(101);
        write(service_path, &policy);
        changed.services[0] = pin(service_path);
        assert!(prepared
            .inspect_successor_configuration(&f.installation, &changed, &fingerprint)
            .is_err());
        fs::write(service_path, &original_service).unwrap();

        // Even equivalent JSON changes the committed raw identity-policy hash.
        let service: Value = serde_json::from_slice(&original_service).unwrap();
        let identity = PathBuf::from(service["identity_file"].as_str().unwrap());
        let original_identity = fs::read(&identity).unwrap();
        let mut modified_identity = original_identity.clone();
        modified_identity.push(b'\n');
        fs::write(&identity, &modified_identity).unwrap();
        assert!(prepared
            .inspect_successor_configuration(&f.installation, &proposed, &fingerprint)
            .is_err());
        fs::write(&identity, &original_identity).unwrap();

        // External JWKS material must be pinned too, even when policy bytes are unchanged.
        let identity_value: Value = serde_json::from_slice(&original_identity).unwrap();
        let jwks = PathBuf::from(
            identity_value["providers"][0]["jwks_file"]
                .as_str()
                .unwrap(),
        );
        let original_jwks = fs::read(&jwks).unwrap();
        let mut changed_jwks = original_jwks.clone();
        changed_jwks.push(b'\n');
        fs::write(&jwks, &changed_jwks).unwrap();
        assert!(prepared
            .inspect_successor_configuration(&f.installation, &proposed, &fingerprint)
            .is_err());
        fs::write(&jwks, &original_jwks).unwrap();
        assert!(prepared
            .inspect_successor_configuration(&f.installation, &proposed, &fingerprint)
            .is_ok());
        assert_eq!(before, hashes(f.root.path()));

        let alias = f.root.path().join("successor-settings/payload-alias.json");
        let target = staged_database.with_extension("admission.json");
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        let mut alias_proposal = proposed.clone();
        alias_proposal.services[0] = pin(&alias);
        let error = prepared
            .inspect_successor_configuration(&f.installation, &alias_proposal, &fingerprint)
            .err()
            .expect("public dependency alias into prepared payloads must refuse");
        assert_eq!(
            error,
            "successor configuration dependencies must remain outside prepared payload roots"
        );
        fs::remove_file(alias).unwrap();
        assert_eq!(before, hashes(f.root.path()));
    }
}

fn successor_configuration_authorization(
    f: &Fixture,
    complete: &pqc_service::integrity::inspection::transformation::preparation::quiescence::retirement::Certificate,
    original_installation: &Path,
    retirement_file: &Path,
    next: &Identity,
    next_receiver: &Identity,
) -> pqc_service::integrity::inspection::transformation::preparation::successor_configuration::authorization::Permit{
    use pqc_service::integrity::inspection::transformation::{
        preparation::successor_configuration::authorization::{Approval, Draft, Permit},
        Kind,
    };
    let text = |p: &Path| p.to_str().unwrap().to_owned();
    let prepared = &complete.permit.draft.quiescence.permit.draft.prepared;
    let proposed = proposed_successor_installation(f, prepared);
    let proposed_file = f.root.path().join("configuration-proposed.json");
    write(&proposed_file, &serde_json::to_value(&proposed).unwrap());
    let draft_file = f.root.path().join("configuration-draft.json");
    let planned = quiescence_command(&[
        "machine-rollover-successor-config-plan".into(),
        text(original_installation),
        text(retirement_file),
        complete.fingerprint().unwrap(),
        text(&proposed_file),
        "900".into(),
        text(&draft_file),
    ]);
    let draft = Draft::load(&draft_file).unwrap();
    assert_eq!(planned["draft_sha384"], draft.fingerprint().unwrap());
    assert!(draft
        .artifact_path(
            &prepared.draft.evidence.components[0]
                .directory
                .path
                .join("refused-approval.json")
        )
        .is_err());
    assert!(draft
        .artifact_path(&f.database.parent().unwrap().join("refused-approval.json"))
        .is_err());
    assert!(draft
        .artifact_path(&draft.snapshot.private_references_not_read[0].path)
        .is_err());
    assert!(Approval::issue(&draft, &f.source).is_err());
    let mut expired = draft.clone();
    expired.created_at = pqc_service::identity::now().saturating_sub(120);
    expired.expires_at = pqc_service::identity::now().saturating_sub(1);
    assert!(Approval::issue(&expired, next).is_err());
    assert!(Draft::create(
        &f.installation,
        complete.clone(),
        &"a".repeat(96),
        proposed.clone(),
        900
    )
    .is_err());
    assert!(Draft::create(
        &f.installation,
        complete.clone(),
        &complete.fingerprint().unwrap(),
        proposed,
        1
    )
    .is_err());
    let mut approval_files = Vec::new();
    let mut approvals = Vec::new();
    for name in ["q-source", "q-receiver"] {
        let file = f
            .root
            .path()
            .join(format!("configuration-{name}-approval.json"));
        quiescence_command(&[
            "machine-rollover-successor-config-approve".into(),
            text(&draft_file),
            draft.fingerprint().unwrap(),
            text(&f.root.path().join(format!("{name}-candidate-config.json"))),
            text(&file),
        ]);
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        approvals.push(Approval::load(&file).unwrap());
        approval_files.push(file);
    }
    assert!(Permit::collect(&f.installation, draft.clone(), approvals[..1].to_vec()).is_err());
    assert!(Permit::collect(
        &f.installation,
        draft.clone(),
        vec![approvals[0].clone(), approvals[0].clone()]
    )
    .is_err());
    let mut changed_draft = draft.clone();
    changed_draft.nonce = if draft.nonce == "f".repeat(32) {
        "e".repeat(32)
    } else {
        "f".repeat(32)
    };
    assert!(Permit::collect(&f.installation, changed_draft, approvals.clone()).is_err());
    let permit_file = f.root.path().join("configuration-authorization.json");
    let authorized = quiescence_command(&[
        "machine-rollover-successor-config-authorize".into(),
        text(original_installation),
        text(&draft_file),
        draft.fingerprint().unwrap(),
        text(&permit_file),
        text(&approval_files[0]),
        text(&approval_files[1]),
    ]);
    let permit = Permit::load(&permit_file).unwrap();
    assert_eq!(authorized["permit_sha384"], permit.fingerprint().unwrap());
    assert_eq!(authorized["approvals"], 2);
    assert_eq!(authorized["ready"], false);
    assert_eq!(authorized["activated"], false);
    approvals.reverse();
    assert_eq!(
        Permit::collect(&f.installation, draft, approvals)
            .unwrap()
            .fingerprint()
            .unwrap(),
        permit.fingerprint().unwrap()
    );
    let before = hashes(f.root.path());
    let checked = quiescence_command(&[
        "machine-rollover-successor-config-current-check".into(),
        text(original_installation),
        text(&permit_file),
        permit.fingerprint().unwrap(),
    ]);
    assert_eq!(checked["ready"], false);
    assert_eq!(checked["activated"], false);
    for signer in [next, next_receiver] {
        let component = &prepared
            .draft
            .evidence
            .components
            .iter()
            .find(|c| {
                c.component.scope == signer.scope()
                    && matches!(c.component.kind, Kind::Service | Kind::Receiver)
            })
            .unwrap()
            .component;
        let public = permit
            .check_public(
                &permit.fingerprint().unwrap(),
                signer.verifier(),
                component,
                signer.audit_recipient().id(),
            )
            .unwrap();
        assert!(public.configuration_authorized);
        assert_eq!(public.approvals_verified, 2);
        assert!(
            !public.actual_sources_inspected
                && !public.private_credentials_verified
                && !public.ready
                && !public.activated
        );
        assert!(permit
            .check_public(
                &permit.fingerprint().unwrap(),
                signer.verifier(),
                component,
                &"f".repeat(96)
            )
            .is_err());
        let mut wrong_component = component.clone();
        wrong_component.node_id = 99;
        assert!(permit
            .check_public(
                &permit.fingerprint().unwrap(),
                signer.verifier(),
                &wrong_component,
                signer.audit_recipient().id()
            )
            .is_err());
        let mut tampered = permit.clone();
        tampered.draft.snapshot.files[0].sha384 = "f".repeat(96);
        assert!(tampered
            .check_public(
                &tampered.fingerprint().unwrap(),
                signer.verifier(),
                component,
                signer.audit_recipient().id()
            )
            .is_err());
    }
    let service_component = &prepared
        .draft
        .evidence
        .components
        .iter()
        .find(|c| c.component.kind == Kind::Service)
        .unwrap()
        .component;
    assert!(permit
        .check_public(
            &permit.fingerprint().unwrap(),
            f.source.verifier(),
            service_component,
            f.source.audit_recipient().id()
        )
        .is_err());
    assert!(permit
        .check_public(
            &"f".repeat(96),
            next.verifier(),
            service_component,
            next.audit_recipient().id()
        )
        .is_err());
    assert_eq!(before, hashes(f.root.path()));
    permit
}

fn successor_credential_preflight_cases(
    f: &Fixture,
    permit: &pqc_service::integrity::inspection::transformation::preparation::successor_configuration::authorization::Permit,
    next: &Identity,
    next_receiver: &Identity,
) -> Vec<pqc_service::integrity::inspection::transformation::preparation::successor_configuration::credentials::Observation>{
    use pqc_service::integrity::inspection::transformation::{
        preparation::successor_configuration::credentials::{Observation, Role},
        Kind,
    };
    let text = |p: &Path| p.to_str().unwrap().to_owned();
    let prepared = &permit
        .draft
        .retirement
        .permit
        .draft
        .quiescence
        .permit
        .draft
        .prepared;
    let source_component = &prepared
        .draft
        .evidence
        .components
        .iter()
        .find(|c| c.component.kind == Kind::Service)
        .unwrap()
        .component;
    let service_file = &permit.draft.proposed.services[0].file;
    let permit_sha = permit.fingerprint().unwrap();
    let original = hashes(f.root.path());
    assert!(permit
        .check_local_credentials(
            &permit_sha,
            next.verifier(),
            source_component,
            next.audit_recipient().id(),
            service_file
        )
        .is_err());
    assert_eq!(original, hashes(f.root.path()));

    let private = f.root.path().join("local-credentials");
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    let source_config: Value = serde_json::from_slice(
        &fs::read(f.root.path().join("q-source-candidate-config.json")).unwrap(),
    )
    .unwrap();
    let receiver_config: Value = serde_json::from_slice(
        &fs::read(f.root.path().join("q-receiver-candidate-config.json")).unwrap(),
    )
    .unwrap();
    let source_secret = fs::read(source_config["secret_key_file"].as_str().unwrap()).unwrap();
    let receiver_secret = fs::read(receiver_config["secret_key_file"].as_str().unwrap()).unwrap();
    write_private_bytes(&private.join("source-signing.json"), &receiver_secret);
    write_private_bytes(&private.join("receiver-signing.json"), &receiver_secret);
    write_private_bytes(
        &private.join("publisher-tls.key"),
        &fs::read(fixture("raft-test-node-1.key")).unwrap(),
    );
    write_private_bytes(
        &private.join("receiver-tls.key"),
        &fs::read(fixture("raft-test-node-2.key")).unwrap(),
    );
    assert!(permit
        .check_local_credentials(
            &permit_sha,
            next.verifier(),
            source_component,
            next.audit_recipient().id(),
            service_file
        )
        .is_err());
    write_private_bytes(&private.join("source-signing.json"), &source_secret);
    fs::set_permissions(
        private.join("source-signing.json"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(permit
        .check_local_credentials(
            &permit_sha,
            next.verifier(),
            source_component,
            next.audit_recipient().id(),
            service_file
        )
        .is_err());
    fs::set_permissions(
        private.join("source-signing.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    write_private_bytes(
        &private.join("publisher-tls.key"),
        &fs::read(fixture("raft-test-node-2.key")).unwrap(),
    );
    assert!(permit
        .check_local_credentials(
            &permit_sha,
            next.verifier(),
            source_component,
            next.audit_recipient().id(),
            service_file
        )
        .is_err());
    write_private_bytes(
        &private.join("publisher-tls.key"),
        &fs::read(fixture("raft-test-node-1.key")).unwrap(),
    );

    let service_bytes = fs::read(service_file).unwrap();
    let mut changed = service_bytes.clone();
    changed.push(b'\n');
    fs::write(service_file, changed).unwrap();
    assert!(permit
        .check_local_credentials(
            &permit_sha,
            next.verifier(),
            source_component,
            next.audit_recipient().id(),
            service_file
        )
        .is_err());
    fs::write(service_file, &service_bytes).unwrap();

    // No prepared output or capture may be required for credential-only checks.
    let before = hashes(f.root.path());
    let roots = prepared
        .draft
        .evidence
        .components
        .iter()
        .map(|c| c.directory.path.clone())
        .chain(std::iter::once(
            prepared.draft.permit.plan.capture.plan.root.clone(),
        ))
        .collect::<Vec<_>>();
    for root in &roots {
        fs::rename(root, root.with_extension("credential-preflight-held")).unwrap();
    }
    let mut checks = Vec::new();
    for entry in &prepared.draft.evidence.components {
        let receiver = entry.component.kind == Kind::Receiver;
        let owner = if receiver { next_receiver } else { next };
        let config = if receiver {
            &permit.draft.proposed.receivers[0].file
        } else {
            service_file
        };
        checks.push(permit.check_local_credentials(
            &permit_sha,
            owner.verifier(),
            &entry.component,
            owner.audit_recipient().id(),
            config,
        ));
    }
    for root in roots.iter().rev() {
        fs::rename(root.with_extension("credential-preflight-held"), root).unwrap();
    }
    for (entry, check) in prepared.draft.evidence.components.iter().zip(checks) {
        let checked =
            check.expect("credential-only preflight must work without any prepared/capture roots");
        assert!(
            checked.private_credentials_verified
                && !checked.data_root_custody_established
                && !checked.network_connectivity_verified
                && !checked.ready
                && !checked.activated
        );
        let owner = if entry.component.kind == Kind::Receiver {
            next_receiver
        } else {
            next
        };
        let expected = if entry.component.kind == Kind::Receiver {
            vec![Role::MachineSigning, Role::AuditReceiverTls]
        } else {
            vec![Role::MachineSigning, Role::AuditPublisherTls]
        };
        assert_eq!(checked.observation.content.roles, expected);
        let observation = &checked.observation;
        let public = observation
            .check_public(
                permit,
                &permit_sha,
                owner.verifier(),
                &entry.component,
                owner.audit_recipient().id(),
                &observation.content.nonce,
            )
            .unwrap();
        assert!(
            !public.private_files_opened
                && !public.data_root_custody_established
                && !public.ready
                && !public.activated
        );
        assert!(observation
            .check_public(
                permit,
                &permit_sha,
                owner.verifier(),
                &entry.component,
                owner.audit_recipient().id(),
                &"f".repeat(32)
            )
            .is_err());
        let mut tampered = observation.clone();
        tampered.content.roles = vec![Role::MachineSigning];
        assert!(tampered
            .check_public(
                permit,
                &permit_sha,
                owner.verifier(),
                &entry.component,
                owner.audit_recipient().id(),
                &observation.content.nonce
            )
            .is_err());
        let mut expired = observation.clone();
        expired.content.expires_at = pqc_service::identity::now().saturating_sub(1);
        assert!(expired
            .check_public(
                permit,
                &permit_sha,
                owner.verifier(),
                &entry.component,
                owner.audit_recipient().id(),
                &observation.content.nonce
            )
            .is_err());
    }
    assert_eq!(before, hashes(f.root.path()));

    let permit_file = f.root.path().join("configuration-authorization.json");
    let mut observations = Vec::new();
    for entry in &prepared.draft.evidence.components {
        let receiver = entry.component.kind == Kind::Receiver;
        let owner = if receiver { next_receiver } else { next };
        let trust = if receiver {
            &receiver_config["trusted_keys_file"]
        } else {
            &source_config["trusted_keys_file"]
        };
        let verification = f.root.path().join(format!(
            "credentials-{:?}-verification.json",
            entry.component.kind
        ));
        write_private_bytes(
            &verification,
            &serde_json::to_vec(&json!({"scope":owner.scope(),"trusted_keys_file":trust})).unwrap(),
        );
        let kind = match entry.component.kind {
            Kind::Service => "service",
            Kind::LocalAudit => "local-audit",
            Kind::Receiver => "receiver",
        };
        let file = f
            .root
            .path()
            .join(format!("credentials-{kind}-observation.json"));
        let config = if receiver {
            &permit.draft.proposed.receivers[0].file
        } else {
            service_file
        };
        let result = quiescence_command(&[
            "machine-rollover-successor-credentials-check".into(),
            text(&permit_file),
            permit_sha.clone(),
            text(&verification),
            text(&f.source_config.audit_recipient_file),
            kind.into(),
            owner.scope().into(),
            owner.node_id().to_string(),
            text(config),
            text(&file),
        ]);
        assert_eq!(result["private_credentials_verified"], true);
        for flag in [
            "data_root_custody_established",
            "network_connectivity_verified",
            "ready",
            "activated",
        ] {
            assert_eq!(result[flag], false);
        }
        let observation = Observation::load(&file).unwrap();
        assert_eq!(
            result["observation_sha384"],
            observation.fingerprint().unwrap()
        );
        let verified = quiescence_command(&[
            "machine-rollover-successor-credentials-public-check".into(),
            text(&permit_file),
            permit_sha.clone(),
            text(&file),
            observation.content.nonce.clone(),
            text(&verification),
            text(&f.source_config.audit_recipient_file),
            kind.into(),
            owner.scope().into(),
            owner.node_id().to_string(),
        ]);
        assert_eq!(verified["private_files_opened"], false);
        assert_eq!(verified["ready"], false);
        assert_eq!(verified["activated"], false);
        observations.push(observation);
    }
    let after = hashes(f.root.path());
    for (path, hash) in original {
        assert_eq!(after.get(&path), Some(&hash));
    }
    observations
}

fn quiescence_command(args: &[String]) -> Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
    command.args(args);
    if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
        command.arg("--insecure-development");
    }
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}
#[test]
fn authorized_source_quiescence_binds_both_rosters_and_preserves_every_other_file() {
    use pqc_service::integrity::inspection::transformation::{preparation::quiescence as q, Kind};
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let (f, prepared, _next, _receiver) = quiescence_fixture(cipher);
        write_private_bytes(&f.source_config.secret_key_file, &f.source_secret);
        write_private_bytes(&f.receiver_config.secret_key_file, &f.receiver_secret);
        let installation_file = f.root.path().join("q-installation.json");
        write(
            &installation_file,
            &serde_json::to_value(&f.installation).unwrap(),
        );
        let draft_file = f.root.path().join("q-draft.json");
        let text = |p: &Path| p.to_string_lossy().into_owned();
        let result = quiescence_command(&[
            "machine-rollover-quiesce-plan".into(),
            text(&installation_file),
            text(&f.root.path().join("q-prepared.json")),
            "900".into(),
            text(&draft_file),
        ]);
        let draft = q::Draft::load(&draft_file).unwrap();
        assert_eq!(result["draft_sha384"], draft.fingerprint().unwrap());
        assert_eq!(
            draft.prepared.fingerprint().unwrap(),
            prepared.fingerprint().unwrap()
        );
        let baseline = draft
            .files
            .iter()
            .map(|p| (p.path.clone(), fs::read(&p.path).unwrap()))
            .collect::<BTreeMap<_, _>>();
        let old_source = f.root.path().join("q-current-source-config.json");
        let old_receiver = f.root.path().join("q-current-receiver-config.json");
        write(
            &old_source,
            &serde_json::to_value(&f.source_config).unwrap(),
        );
        write(
            &old_receiver,
            &serde_json::to_value(&f.receiver_config).unwrap(),
        );
        let roles = [
            (old_source.clone(), "previous-approval"),
            (
                f.root.path().join("q-source-candidate-config.json"),
                "successor-possession",
            ),
            (old_receiver.clone(), "previous-approval"),
            (
                f.root.path().join("q-receiver-candidate-config.json"),
                "successor-possession",
            ),
        ];
        let mut approval_files = Vec::new();
        let mut approvals = Vec::new();
        for (index, (config, role)) in roles.iter().enumerate() {
            let file = f.root.path().join(format!("q-approval-{index}.json"));
            quiescence_command(&[
                "machine-rollover-quiesce-approve".into(),
                text(&installation_file),
                text(&draft_file),
                text(config),
                (*role).into(),
                text(&file),
            ]);
            approvals.push(q::Approval::load(&file).unwrap());
            approval_files.push(text(&file));
        }
        assert!(
            q::Permit::collect(&f.installation, draft.clone(), approvals[..3].to_vec()).is_err()
        );
        let mut duplicated = approvals.clone();
        duplicated.push(approvals[0].clone());
        assert!(q::Permit::collect(&f.installation, draft.clone(), duplicated).is_err());
        let mut altered = draft.clone();
        altered.files[0].sha384 = "a".repeat(96);
        assert!(q::Permit::collect(&f.installation, altered, approvals.clone()).is_err());
        let permit = q::Permit::collect(&f.installation, draft, approvals).unwrap();
        let permit_file = f.root.path().join("q-permit.json");
        let mut authorize = vec![
            "machine-rollover-quiesce-authorize".into(),
            text(&installation_file),
            text(&draft_file),
            text(&permit_file),
        ];
        authorize.extend(approval_files);
        let result = quiescence_command(&authorize);
        assert_eq!(result["permit_sha384"], permit.fingerprint().unwrap());
        let initial = quiescence_command(&[
            "machine-rollover-quiesce-status".into(),
            text(&installation_file),
            text(&permit_file),
        ]);
        assert_eq!(initial["complete_quiescence"], false);
        assert!(!permit.status(&f.installation).unwrap().complete_quiescence);
        // Every declared source and every successor must be stopped, even when
        // this command changes only one component.
        for busy_path in [
            f.database.with_extension("sqlite.lock"),
            permit.draft.prepared.draft.evidence.components[0]
                .directory
                .path
                .join(".keyloom-staging"),
        ] {
            let busy = fs::File::open(&busy_path).unwrap();
            fs2::FileExt::try_lock_exclusive(&busy).unwrap();
            let source = &permit.draft.sources[0];
            assert!(permit
                .apply(&f.installation, &source.component, &f.source)
                .is_err());
            assert!(!source.guard.with_extension("pending").exists());
            drop(busy);
        }
        // Bit-identical non-guard replacement is still a custody change.
        // Restore the original inode only as disposable-fixture cleanup.
        let public_file = f.database.parent().unwrap().join("jwks.json");
        let saved = public_file.with_extension("retained");
        let bytes = fs::read(&public_file).unwrap();
        fs::rename(&public_file, &saved).unwrap();
        fs::write(&public_file, &bytes).unwrap();
        assert!(permit.status(&f.installation).is_err());
        assert_eq!(fs::read(&public_file).unwrap(), bytes);
        fs::rename(&saved, &public_file).unwrap();
        let certificate_path = f.root.path().join("q-certificate.json");
        assert!(
            q::Certificate::finish(&f.installation, permit.clone(), &certificate_path).is_err()
        );
        assert!(!certificate_path.exists());
        for (index, source) in permit.draft.sources.iter().enumerate() {
            let signer = if source.component.kind == Kind::Receiver {
                &*f.receiver
            } else {
                &*f.source
            };
            let wrong = if source.component.kind == Kind::Receiver {
                &*f.source
            } else {
                &*f.receiver
            };
            assert!(permit
                .apply(&f.installation, &source.component, wrong)
                .is_err());
            #[cfg(feature = "test-faults")]
            if index == 0 {
                for point in [
                    q::InterruptionPoint::Intent,
                    q::InterruptionPoint::Temporary,
                    q::InterruptionPoint::Guard,
                    q::InterruptionPoint::Receipt,
                ] {
                    assert!(permit
                        .apply_with_interruption(&f.installation, &source.component, signer, point)
                        .is_err());
                    assert!(source.guard.with_extension("pending").exists());
                    if point == q::InterruptionPoint::Intent {
                        let pending = source.guard.with_extension("pending");
                        let saved = fs::read(&pending).unwrap();
                        fs::write(&pending, b"partial intent").unwrap();
                        assert!(permit
                            .apply(&f.installation, &source.component, signer)
                            .is_err());
                        assert_eq!(fs::read(&pending).unwrap(), b"partial intent");
                        // Deliberate test corruption/cleanup is not an operator
                        // recovery recipe; production never rewrites this file.
                        fs::write(&pending, saved).unwrap();
                    }
                    assert!(Store::sealed_with_cipher(
                        &f.database,
                        &f.registry,
                        cipher,
                        f.source.clone()
                    )
                    .is_err());
                    assert!(!permit.status(&f.installation).unwrap().complete_quiescence);
                    assert!(q::Certificate::finish(
                        &f.installation,
                        permit.clone(),
                        &certificate_path
                    )
                    .is_err());
                    assert!(!certificate_path.exists());
                }
            }
            let kind = match source.component.kind {
                Kind::Service => "service",
                Kind::LocalAudit => "local-audit",
                Kind::Receiver => "receiver",
            };
            let config = if source.component.kind == Kind::Receiver {
                &old_receiver
            } else {
                &old_source
            };
            let result = quiescence_command(&[
                "machine-rollover-quiesce-apply".into(),
                text(&installation_file),
                text(&permit_file),
                kind.into(),
                source.component.scope.clone(),
                source.component.node_id.to_string(),
                text(config),
            ]);
            assert_eq!(result["result"], "source_quiesced_not_retired");
            let path = source.guard.with_extension("quiescence-receipt.json");
            let receipt: q::Receipt = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            let bytes = fs::read(&path).unwrap();
            let retried = permit
                .apply(&f.installation, &source.component, signer)
                .unwrap();
            assert_eq!(
                serde_json::to_vec(&receipt).unwrap(),
                serde_json::to_vec(&retried).unwrap()
            );
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert!(f.installation.inspect().is_err());
            let status = permit.status(&f.installation).unwrap();
            assert_eq!(
                status.complete_quiescence,
                index + 1 == permit.draft.sources.len()
            );
            assert!(!status.retired && !status.activated);
            if index + 1 < permit.draft.sources.len() {
                assert!(
                    q::Certificate::finish(&f.installation, permit.clone(), &certificate_path)
                        .is_err()
                );
            }
        }
        for (path, bytes) in baseline {
            if !permit.draft.sources.iter().any(|s| s.guard == path) {
                assert_eq!(fs::read(path).unwrap(), bytes);
            }
        }
        assert!(
            Store::sealed_with_cipher(&f.database, &f.registry, cipher, f.source.clone()).is_err()
        );
        let result = quiescence_command(&[
            "machine-rollover-quiesce-finish".into(),
            text(&installation_file),
            text(&permit_file),
            text(&certificate_path),
        ]);
        let certificate = q::Certificate::load(&certificate_path).unwrap();
        let recorded = certificate.fingerprint().unwrap();
        assert_eq!(result["certificate_sha384"], recorded);
        let checked = quiescence_command(&[
            "machine-rollover-quiesce-check".into(),
            text(&installation_file),
            text(&certificate_path),
            recorded.clone(),
        ]);
        assert_eq!(checked["complete_quiescence"], true);
        assert_eq!(checked["retired"], false);
        assert_eq!(checked["activated"], false);
        assert!(
            certificate
                .check(&f.installation, &recorded)
                .unwrap()
                .complete_quiescence
        );
        let bytes = fs::read(&certificate_path).unwrap();
        q::Certificate::finish(&f.installation, permit.clone(), &certificate_path).unwrap();
        assert_eq!(fs::read(&certificate_path).unwrap(), bytes);
        assert!(certificate.check(&f.installation, &"f".repeat(96)).is_err());
        fs::write(&certificate_path, b"partial").unwrap();
        assert!(q::Certificate::finish(&f.installation, permit, &certificate_path).is_err());
        assert_eq!(fs::read(&certificate_path).unwrap(), b"partial");
    }
}

#[test]
fn abort_renewal_preserves_two_interrupted_preparations_and_newer_signed_state() {
    use pqc_service::integrity::{
        inspection::transformation::{
            preparation::quiescence::{self as q, abort},
            Kind,
        },
        rollover::ApprovalRole,
    };
    for (cipher, repeat) in [
        (StorageCipher::ChaCha20Poly1305, false),
        (StorageCipher::Aes256Gcm, false),
        (StorageCipher::ChaCha20Poly1305, true),
        (StorageCipher::Aes256Gcm, true),
    ] {
        eprintln!("local-return workflow starting: {cipher:?}");
        let (f, prepared, next, receiver) = quiescence_fixture(cipher);
        let local_artifacts = f.installation.inspect().unwrap().derived_plan.artifacts;
        let signers = [
            (&*f.source, ApprovalRole::PreviousApproval),
            (&*next, ApprovalRole::SuccessorPossession),
            (&*f.receiver, ApprovalRole::PreviousApproval),
            (&*receiver, ApprovalRole::SuccessorPossession),
        ];
        let draft = q::Draft::create(&f.installation, prepared, 900).unwrap();
        let approvals = signers
            .iter()
            .map(|(signer, role)| {
                q::Approval::issue(&f.installation, &draft, signer, *role).unwrap()
            })
            .collect();
        let base = q::Permit::collect(&f.installation, draft, approvals).unwrap();
        let local = base
            .draft
            .sources
            .iter()
            .find(|s| s.component.kind == Kind::LocalAudit)
            .unwrap()
            .component
            .clone();
        let service = base
            .draft
            .sources
            .iter()
            .find(|s| s.component.kind == Kind::Service)
            .unwrap()
            .component
            .clone();
        base.apply(&f.installation, &local, &f.source).unwrap();
        let approve = |draft: abort::Draft| {
            let approvals = signers
                .iter()
                .map(|(signer, role)| {
                    abort::Approval::issue(&f.installation, &draft, signer, *role).unwrap()
                })
                .collect();
            abort::Permit::collect(&f.installation, draft, approvals).unwrap()
        };
        let first = approve(
            abort::Draft::create(&f.installation, f.installation.clone(), base.clone(), 900)
                .unwrap(),
        );
        first.prepare(&f.installation, &local, &f.source).unwrap();
        let first_ready = first.readiness_path(&local).unwrap();
        let first_ready_bytes = fs::read(&first_ready).unwrap();
        let earlier_image = fs::read(&f.database).unwrap();
        let advance = |operation: &str| {
            let store =
                Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
                    .unwrap();
            store.audit(&json!({"operation":operation})).unwrap();
        };
        advance("signed_write_after_first_partial_abort_prepare");
        assert!(first.preparation_status(&f.installation).is_err());
        assert!(first.prepare(&f.installation, &service, &f.source).is_err());
        assert!(abort::Draft::renew(
            &f.installation,
            f.installation.clone(),
            first.clone(),
            &"a".repeat(96),
            900
        )
        .is_err());
        // Unknown phase files are never accepted as a repair instruction.
        let guard = &base
            .draft
            .sources
            .iter()
            .find(|s| s.component == local)
            .unwrap()
            .guard;
        let unknown = guard.with_extension("abort-undeclared.pending");
        write_private_bytes(&unknown, b"unknown phase");
        let unchanged = hashes(f.root.path());
        assert!(abort::Draft::renew(
            &f.installation,
            f.installation.clone(),
            first.clone(),
            &first.fingerprint().unwrap(),
            900
        )
        .is_err());
        assert_eq!(hashes(f.root.path()), unchanged);
        fs::remove_file(&unknown).unwrap(); // Disposable-fixture cleanup only.
        let installation_file = f.root.path().join("renew-installation.json");
        write(
            &installation_file,
            &serde_json::to_value(&f.installation).unwrap(),
        );
        let previous_file = f.root.path().join("renew-first-permit.json");
        write_private_bytes(&previous_file, &serde_json::to_vec(&first).unwrap());
        let renewed_file = f.root.path().join("renew-second-draft.json");
        let text = |p: &Path| p.to_string_lossy().into_owned();
        let planned = quiescence_command(&[
            "machine-rollover-abort-renew-plan".into(),
            text(&installation_file),
            text(&installation_file),
            text(&previous_file),
            first.fingerprint().unwrap(),
            "900".into(),
            text(&renewed_file),
        ]);
        let second_draft = abort::Draft::load(&renewed_file).unwrap();
        assert_eq!(planned["draft_sha384"], second_draft.fingerprint().unwrap());
        assert_eq!(
            second_draft
                .previous
                .as_ref()
                .unwrap()
                .fingerprint()
                .unwrap(),
            first.fingerprint().unwrap()
        );
        let mut reused = second_draft.clone();
        reused.nonce = first.draft.nonce.clone();
        assert!(reused.fingerprint().is_err());
        assert!(abort::Permit::collect(
            &f.installation,
            second_draft.clone(),
            first.approvals.clone()
        )
        .is_err());
        let second = approve(second_draft);
        assert!(
            !second
                .preparation_status(&f.installation)
                .unwrap()
                .all_sources_ready
        );
        second.prepare(&f.installation, &local, &f.source).unwrap();
        assert_ne!(
            first.readiness_path(&local).unwrap(),
            second.readiness_path(&local).unwrap()
        );
        assert_eq!(fs::read(&first_ready).unwrap(), first_ready_bytes);
        advance("signed_write_after_second_partial_abort_prepare");
        let latest = fs::read(&f.database).unwrap();
        assert!(second.preparation_status(&f.installation).is_err());
        // A valid image at the original capture is now below the second
        // approval's minimum. Never rewrite it forward or discard the minimum.
        fs::write(&f.database, &earlier_image).unwrap();
        assert_eq!(
            abort::Draft::renew(
                &f.installation,
                f.installation.clone(),
                second.clone(),
                &second.fingerprint().unwrap(),
                900
            )
            .err(),
            Some("abort current signed state regressed or changed at the captured position")
        );
        fs::write(&f.database, &latest).unwrap(); // Restore fixture state only.
                                                  // Missing previously approved evidence also refuses. Restore the exact
                                                  // original inode as fixture cleanup, not an operator recovery recipe.
        let retained = f.root.path().join("retained-first-ready");
        fs::rename(&first_ready, &retained).unwrap();
        assert!(abort::Draft::renew(
            &f.installation,
            f.installation.clone(),
            second.clone(),
            &second.fingerprint().unwrap(),
            900
        )
        .is_err());
        fs::rename(&retained, &first_ready).unwrap();
        let before = hashes(f.root.path());
        let third = approve(
            abort::Draft::renew(
                &f.installation,
                f.installation.clone(),
                second.clone(),
                &second.fingerprint().unwrap(),
                900,
            )
            .unwrap(),
        );
        #[cfg(feature = "test-faults")]
        assert_eq!(
            third
                .prepare_with_interruption(
                    &f.installation,
                    &service,
                    &f.source,
                    abort::preparation::InterruptionPoint::Anchor
                )
                .err(),
            Some("injected abort preparation interruption; preserve evidence")
        );
        for state in &third.draft.evidence.sources {
            let signer = if state.source.component.kind == Kind::Receiver {
                &f.receiver
            } else {
                &f.source
            };
            third
                .prepare(&f.installation, &state.source.component, signer)
                .unwrap();
        }
        let status = third.preparation_status(&f.installation).unwrap();
        assert!(status.all_sources_ready);
        assert!(!status.source_admission_restored && !status.successor_activated);
        assert!(first.preparation_status(&f.installation).is_err());
        assert!(second.preparation_status(&f.installation).is_err());
        assert!(
            Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
                .is_err()
        );
        let commit = abort::preparation::Commit::finish(
            &f.installation,
            third,
            &f.root.path().join("renewed-return-commit.json"),
        )
        .unwrap();
        commit
            .check_prepared(&f.installation, &commit.fingerprint().unwrap())
            .unwrap();
        let after = hashes(f.root.path());
        for (path, digest) in before {
            assert_eq!(after.get(&path), Some(&digest));
        }
        assert_eq!(fs::read(&f.database).unwrap(), latest);
        let fingerprint = commit.fingerprint().unwrap();
        let checked = commit
            .check_public(
                &fingerprint,
                f.source.verifier(),
                &service,
                f.source.audit_recipient().id(),
            )
            .unwrap();
        assert_eq!(
            checked.result,
            "verified_public_abort_decision_not_restored"
        );
        assert!(!checked.source_state_inspected && !checked.root_custody_established);
        assert!(!checked.source_admission_restored && !checked.successor_activated);
        assert!(commit
            .check_public(
                &"f".repeat(96),
                f.source.verifier(),
                &service,
                f.source.audit_recipient().id()
            )
            .is_err());
        assert!(commit
            .check_public(
                &fingerprint,
                next.verifier(),
                &service,
                f.source.audit_recipient().id()
            )
            .is_err());
        let mut wrong_recipient = f.source.audit_recipient().id().to_owned();
        let replacement = if wrong_recipient.starts_with('a') {
            "b"
        } else {
            "a"
        };
        wrong_recipient.replace_range(..1, replacement);
        assert!(commit
            .check_public(
                &fingerprint,
                f.source.verifier(),
                &service,
                &wrong_recipient
            )
            .is_err());
        let mut incomplete = commit.clone();
        incomplete.receipts.pop();
        assert!(incomplete
            .check_public(
                &incomplete.fingerprint().unwrap(),
                f.source.verifier(),
                &service,
                f.source.audit_recipient().id()
            )
            .is_err());
        let mut incomplete_history = commit.clone();
        incomplete_history
            .permit
            .draft
            .previous
            .as_mut()
            .unwrap()
            .approvals
            .pop();
        assert!(incomplete_history
            .check_public(
                &incomplete_history.fingerprint().unwrap(),
                f.source.verifier(),
                &service,
                f.source.audit_recipient().id()
            )
            .is_err());
        let mut substituted = commit.clone();
        let witness = &substituted
            .permit
            .draft
            .quiescence
            .draft
            .prepared
            .draft
            .permit
            .plan
            .capture
            .plan
            .witnesses
            .receipts[0];
        let wrong_domain = substituted
            .permit
            .approvals
            .iter()
            .find(|a| {
                a.scope == witness.scope
                    && a.role == witness.role
                    && a.proof.node_id == witness.proof.node_id
            })
            .unwrap()
            .proof
            .clone();
        substituted
            .permit
            .draft
            .quiescence
            .draft
            .prepared
            .draft
            .permit
            .plan
            .capture
            .plan
            .witnesses
            .receipts[0]
            .proof = wrong_domain;
        assert!(substituted
            .check_public(
                &substituted.fingerprint().unwrap(),
                f.source.verifier(),
                &service,
                f.source.audit_recipient().id()
            )
            .is_err());
        // Public verification must still work when every declared source,
        // capture, output and original configuration path is unavailable.
        // Keep only independently copied public pins and the public decision.
        let public_root = tempfile::tempdir().unwrap();
        let keys = public_root.path().join("local-trusted.json");
        fs::copy(&f.source_config.trusted_keys_file, &keys).unwrap();
        let verification = public_root.path().join("local-verification.json");
        write(
            &verification,
            &serde_json::to_value(pqc_service::integrity::VerificationConfig {
                scope: f.source.scope().into(),
                trusted_keys_file: keys,
            })
            .unwrap(),
        );
        let recipient = public_root.path().join("local-audit-recipient.json");
        write_private_bytes(
            &recipient,
            &f.source.audit_recipient().public_document().unwrap(),
        );
        let decision = public_root.path().join("return-decision.json");
        write_private_bytes(&decision, &serde_json::to_vec(&commit).unwrap());
        let moved = f.root.path().with_extension("public-check-offline");
        assert!(!moved.exists());
        fs::rename(f.root.path(), &moved).unwrap();
        let unavailable = !f.database.exists();
        let public = commit.check_public(
            &fingerprint,
            f.source.verifier(),
            &service,
            f.source.audit_recipient().id(),
        );
        let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
        command.args([
            "machine-rollover-abort-public-check".into(),
            text(&decision),
            fingerprint,
            text(&verification),
            text(&recipient),
            "service".into(),
            service.scope.clone(),
            service.node_id.to_string(),
        ]);
        if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
            command.arg("--insecure-development");
        }
        let cli = command.output().unwrap();
        fs::rename(&moved, f.root.path()).unwrap(); // Fixture cleanup only.
        assert!(unavailable);
        public.unwrap();
        assert!(
            cli.status.success(),
            "{}",
            String::from_utf8_lossy(&cli.stderr)
        );
        let result: Value = serde_json::from_slice(&cli.stdout).unwrap();
        assert_eq!(result["source_state_inspected"], false);
        assert_eq!(result["root_custody_established"], false);
        assert_eq!(result["source_admission_restored"], false);
        // Once every source is durably ready, the return decision is closed.
        // Further renewal must not race independent local delivery.
        let fingerprint = commit.fingerprint().unwrap();
        assert_eq!(
            abort::Draft::renew(
                &f.installation,
                f.installation.clone(),
                commit.permit.clone(),
                &commit.permit.fingerprint().unwrap(),
                900
            )
            .err(),
            Some("completed abort predecessor must be delivered, not renewed")
        );
        let mut invalid_identifier = commit.permit.draft.clone();
        invalid_identifier.previous.as_mut().unwrap().draft.nonce = "invalid-identifier".into();
        assert!(invalid_identifier.fingerprint().is_err());
        let mut oversized = commit.permit.draft.clone();
        let pin = oversized.evidence.files[0].clone();
        oversized.evidence.files.resize(2000, pin);
        assert!(oversized.fingerprint().is_err());
        let original_files = hashes(f.root.path());
        let mut service_preparation = None;
        let mut service_artifact = None;
        for artifact in &local_artifacts {
            use pqc_service::integrity::inspection::Artifact;
            let (component, owner, wrong) = match artifact {
                Artifact::Service { scope, node_id, .. } => (
                    pqc_service::integrity::inspection::transformation::Component {
                        kind: Kind::Service,
                        scope: scope.clone(),
                        node_id: *node_id,
                    },
                    &f.source,
                    &f.receiver,
                ),
                Artifact::LocalAudit { scope, node_id, .. } => (
                    pqc_service::integrity::inspection::transformation::Component {
                        kind: Kind::LocalAudit,
                        scope: scope.clone(),
                        node_id: *node_id,
                    },
                    &f.source,
                    &f.receiver,
                ),
                Artifact::Receiver {
                    receiver_scope,
                    receiver_node,
                    ..
                } => (
                    pqc_service::integrity::inspection::transformation::Component {
                        kind: Kind::Receiver,
                        scope: receiver_scope.clone(),
                        node_id: *receiver_node,
                    },
                    &f.receiver,
                    &f.source,
                ),
            };
            let state = commit
                .permit
                .draft
                .evidence
                .sources
                .iter()
                .find(|s| s.source.component == component)
                .unwrap();
            let guard_bytes = fs::read(&state.source.guard).unwrap();
            let startup = fs::read(state.source.guard.with_extension("pending")).unwrap();
            assert!(commit
                .prepare_local_return(&fingerprint, artifact, wrong)
                .is_err());
            assert!(commit
                .prepare_local_return(&"f".repeat(96), artifact, owner)
                .is_err());
            #[cfg(feature = "test-faults")]
            if component.kind == Kind::Service {
                use abort::preparation::decision::local_return::InterruptionPoint;
                for point in [InterruptionPoint::Staged, InterruptionPoint::Published] {
                    assert_eq!(
                        commit
                            .prepare_local_return_with_interruption(
                                &fingerprint,
                                artifact,
                                owner,
                                point
                            )
                            .err(),
                        Some("injected local return interruption; preserve evidence")
                    );
                    assert_eq!(fs::read(&state.source.guard).unwrap(), guard_bytes);
                    assert_eq!(
                        fs::read(state.source.guard.with_extension("pending")).unwrap(),
                        startup
                    );
                    assert!(Store::sealed_with_cipher(
                        &f.database,
                        &f.registry,
                        f.cipher,
                        f.source.clone()
                    )
                    .is_err());
                }
            }
            // Service delivery is local even when the receiver's original root
            // is unavailable. Restore the directory only as fixture cleanup.
            let receiver_root = f.root.path().join("receiver");
            let retained_receiver = f.root.path().join("receiver-offline-local-return");
            if component.kind == Kind::Service {
                fs::rename(&receiver_root, &retained_receiver).unwrap();
            }
            let prepared = commit.prepare_local_return(&fingerprint, artifact, owner);
            if component.kind == Kind::Service {
                fs::rename(&retained_receiver, &receiver_root).unwrap();
            }
            let prepared = prepared.unwrap();
            eprintln!("local preparation verified: {:?}", component.kind);
            assert_eq!(prepared.result, "local_abort_return_prepared_not_admitted");
            assert!(prepared.startup_blocked);
            assert!(!prepared.source_admission_restored && !prepared.successor_activated);
            assert_eq!(fs::read(&state.source.guard).unwrap(), guard_bytes);
            assert_eq!(
                fs::read(state.source.guard.with_extension("pending")).unwrap(),
                startup
            );
            let target = state.source.guard.with_extension("abort-return.pending");
            let bytes = fs::read(&target).unwrap();
            let retried = commit
                .prepare_local_return(&fingerprint, artifact, owner)
                .unwrap();
            assert_eq!(retried.preparation_sha384, prepared.preparation_sha384);
            assert_eq!(
                retried.candidate_guard_sha384,
                prepared.candidate_guard_sha384
            );
            assert_eq!(fs::read(&target).unwrap(), bytes);
            fs::write(&target, b"partial unrecognized return record").unwrap();
            assert!(commit
                .prepare_local_return(&fingerprint, artifact, owner)
                .is_err());
            assert_eq!(
                fs::read(&target).unwrap(),
                b"partial unrecognized return record"
            );
            write_private_bytes(&target, &bytes); // Disposable fixture only.
            let archive = commit
                .prepare_local_archive_plan(&fingerprint, artifact, owner)
                .unwrap();
            assert!(!archive.files_moved && archive.startup_blocked);
            assert!(!archive.source_admission_restored);
            assert!(!archive.archive_directory.exists());
            let plan_path =
                return_proof(&state.source.guard, &commit.fingerprint().unwrap(), "plan");
            let plan_bytes = fs::read(&plan_path).unwrap();
            let retry = commit
                .prepare_local_archive_plan(&fingerprint, artifact, owner)
                .unwrap();
            assert_eq!(archive.plan_sha384, retry.plan_sha384);
            assert_eq!(fs::read(&plan_path).unwrap(), plan_bytes);
            assert!(commit
                .prepare_local_archive_plan(&fingerprint, artifact, wrong)
                .is_err());
            let plan: Value = serde_json::from_slice(&plan_bytes).unwrap();
            for entry in plan["entries"].as_array().unwrap() {
                assert_ne!(
                    entry["source"]["path"],
                    state.source.guard.to_str().unwrap()
                );
                assert!(!entry["source"]["path"]
                    .as_str()
                    .unwrap()
                    .ends_with(".sqlite"));
            }
            fs::write(&plan_path, b"unrecognized archive record").unwrap();
            assert!(commit
                .prepare_local_archive_plan(&fingerprint, artifact, owner)
                .is_err());
            assert_eq!(
                fs::read(&plan_path).unwrap(),
                b"unrecognized archive record"
            );
            write_private_bytes(&plan_path, &plan_bytes);
            assert_eq!(fs::read(&state.source.guard).unwrap(), guard_bytes);
            assert_eq!(
                fs::read(state.source.guard.with_extension("pending")).unwrap(),
                startup
            );
            if component.kind == Kind::Service {
                service_preparation = Some(prepared.preparation_sha384);
                service_artifact = Some(artifact.clone());
            }
        }
        let secret = f.root.path().join("local-return-machine-private.json");
        write_private_bytes(&secret, &f.source_secret);
        let mut signer = f.source_config.clone();
        signer.secret_key_file = secret;
        let signer_file = f.root.path().join("local-return-machine.json");
        write(&signer_file, &serde_json::to_value(signer).unwrap());
        let artifact_file = f.root.path().join("local-return-artifact.json");
        write(
            &artifact_file,
            &serde_json::to_value(service_artifact.unwrap()).unwrap(),
        );
        let local = quiescence_command(&[
            "machine-rollover-abort-local-prepare".into(),
            text(&decision),
            fingerprint,
            text(&artifact_file),
            text(&signer_file),
        ]);
        assert_eq!(local["preparation_sha384"], service_preparation.unwrap());
        assert_eq!(local["source_admission_restored"], false);
        assert!(
            Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
                .is_err()
        );
        let after = hashes(f.root.path());
        for (path, digest) in original_files {
            assert_eq!(after.get(&path), Some(&digest));
        }

        // Archive delivery remains local, resumable and non-admitting.
        for artifact in &local_artifacts {
            use pqc_service::integrity::inspection::Artifact;
            use std::os::unix::fs::MetadataExt;
            let (guard, owner) = match artifact {
                Artifact::Service { database, .. } => {
                    (database.with_extension("admission.json"), &f.source)
                }
                Artifact::LocalAudit { descriptor, .. } => (
                    descriptor.directory.join("denials.admission.json"),
                    &f.source,
                ),
                Artifact::Receiver { database, .. } => {
                    (database.with_extension("admission.json"), &f.receiver)
                }
            };
            let plan: Value = serde_json::from_slice(
                &fs::read(return_proof(&guard, &commit.fingerprint().unwrap(), "plan")).unwrap(),
            )
            .unwrap();
            let directory = PathBuf::from(plan["directory"].as_str().unwrap());
            let primary = guard.with_extension("pending");
            let before_guard = fs::read(&guard).unwrap();
            let before_primary = fs::read(&primary).unwrap();
            let decision_sha = commit.fingerprint().unwrap();
            assert!(commit
                .archive_local_return_metadata(&"f".repeat(96), artifact, owner)
                .is_err());
            fs::create_dir(&directory).unwrap();
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
            let unknown = directory.join("unplanned.json");
            write_private_bytes(&unknown, b"foreign archive evidence");
            assert!(commit
                .archive_local_return_metadata(&decision_sha, artifact, owner)
                .is_err());
            assert_eq!(fs::read(&unknown).unwrap(), b"foreign archive evidence");
            fs::remove_file(&unknown).unwrap(); // Disposable fixture only.
            #[cfg(feature = "test-faults")]
            {
                use pqc_service::integrity::inspection::transformation::preparation::quiescence::abort::preparation::decision::local_return::archive::execution::InterruptionPoint;
                assert!(commit
                    .archive_local_return_metadata_with_interruption(
                        &decision_sha,
                        artifact,
                        owner,
                        InterruptionPoint::JournalPublished
                    )
                    .is_err());
                let first = plan["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|e| Path::new(e["source"]["path"].as_str().unwrap()) != primary)
                    .unwrap();
                assert!(commit
                    .archive_local_return_metadata_with_interruption(
                        &decision_sha,
                        artifact,
                        owner,
                        InterruptionPoint::EntryMoved(first)
                    )
                    .is_err());
                assert!(primary.exists());
                assert_eq!(fs::read(&guard).unwrap(), before_guard);
            }
            eprintln!("archive interruption checks completed");
            let delivered = commit
                .archive_local_return_metadata(&decision_sha, artifact, owner)
                .unwrap();
            assert!(delivered.primary_blocker_retained && !delivered.source_admission_restored);
            assert_eq!(
                delivered.archived_files + 1,
                plan["entries"].as_array().unwrap().len()
            );
            let retried = commit
                .archive_local_return_metadata(&decision_sha, artifact, owner)
                .unwrap();
            assert_eq!(delivered.execution_sha384, retried.execution_sha384);
            assert_eq!(fs::read(&guard).unwrap(), before_guard);
            assert_eq!(fs::read(&primary).unwrap(), before_primary);
            for entry in plan["entries"].as_array().unwrap() {
                let original = PathBuf::from(entry["source"]["path"].as_str().unwrap());
                let destination = directory.join(entry["name"].as_str().unwrap());
                if original == primary {
                    assert!(!destination.exists());
                    continue;
                }
                assert!(!original.exists());
                assert_eq!(
                    pqc_service::identity::fingerprint(&fs::read(&destination).unwrap()),
                    entry["source"]["sha384"].as_str().unwrap()
                );
                assert_eq!(
                    fs::metadata(&destination).unwrap().ino(),
                    entry["source"]["inode"].as_u64().unwrap()
                );
            }
        }
        assert!(
            Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
                .is_err()
        );
        for artifact in &local_artifacts {
            use pqc_service::integrity::inspection::Artifact;
            let (guard, owner) = match artifact {
                Artifact::Service { database, .. } => {
                    (database.with_extension("admission.json"), &f.source)
                }
                Artifact::LocalAudit { descriptor, .. } => (
                    descriptor.directory.join("denials.admission.json"),
                    &f.source,
                ),
                Artifact::Receiver { database, .. } => {
                    (database.with_extension("admission.json"), &f.receiver)
                }
            };
            let decision_sha = commit.fingerprint().unwrap();
            assert!(commit
                .complete_local_return(&"f".repeat(96), artifact, owner)
                .is_err());
            #[cfg(feature = "test-faults")]
            {
                use pqc_service::integrity::inspection::transformation::preparation::quiescence::abort::preparation::decision::local_return::archive::execution::completion::InterruptionPoint;
                for point in [
                    InterruptionPoint::GuardStaged,
                    InterruptionPoint::GuardPublished,
                    InterruptionPoint::CompletionPublished,
                    InterruptionPoint::PrimaryArchived,
                ] {
                    assert!(commit
                        .complete_local_return_with_interruption(
                            &decision_sha,
                            artifact,
                            owner,
                            point
                        )
                        .is_err());
                    if point != InterruptionPoint::PrimaryArchived {
                        assert!(guard.with_extension("pending").exists());
                        if matches!(artifact, Artifact::Service { .. }) {
                            assert!(Store::sealed_with_cipher(
                                &f.database,
                                &f.registry,
                                f.cipher,
                                f.source.clone()
                            )
                            .is_err());
                        }
                    }
                }
            }
            eprintln!("completion interruption checks completed");
            let completed = commit
                .complete_local_return(&decision_sha, artifact, owner)
                .unwrap();
            assert!(completed.source_admission_restored && !completed.successor_activated);
            assert!(!guard.with_extension("pending").exists());
            let proof = fs::read(return_proof(
                &guard,
                &commit.fingerprint().unwrap(),
                "complete",
            ))
            .unwrap();
            let retry = commit
                .complete_local_return(&decision_sha, artifact, owner)
                .unwrap();
            assert_eq!(completed.completion_sha384, retry.completion_sha384);
            assert_eq!(
                fs::read(return_proof(
                    &guard,
                    &commit.fingerprint().unwrap(),
                    "complete"
                ))
                .unwrap(),
                proof
            );
        }
        // Normal authenticated mutations must not invalidate completion proofs.
        let store = Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
            .unwrap();
        assert_eq!(store.state(), "sealed");
        store
            .audit(&json!({"operation":"post_return_legitimate_mutation"}))
            .unwrap();
        for artifact in &local_artifacts {
            if !matches!(
                artifact,
                pqc_service::integrity::inspection::Artifact::Service { .. }
            ) {
                continue;
            }
            commit
                .complete_local_return(&commit.fingerprint().unwrap(), artifact, &f.source)
                .unwrap();
        }
        drop(store);
        let store = Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
            .unwrap();
        drop(store);
        for artifact in &local_artifacts {
            use pqc_service::integrity::inspection::Artifact;
            let owner = if matches!(artifact, Artifact::Receiver { .. }) {
                &f.receiver
            } else {
                &f.source
            };
            commit
                .complete_local_return(&commit.fingerprint().unwrap(), artifact, owner)
                .unwrap();
        }
        let receiver_config: Value =
            serde_json::from_slice(&fs::read(&f.installation.receivers[0].file).unwrap()).unwrap();
        let publisher: Value = serde_json::from_slice(&fs::read(&f.publisher).unwrap()).unwrap();
        let descriptor: pqc_service::local_audit::Descriptor =
            serde_json::from_slice(&fs::read(&f.local).unwrap()).unwrap();
        let local = LocalOutbox::open(
            &descriptor,
            f.source.clone(),
            f.cipher,
            Some((
                f.receiver.verifier(),
                publisher["receiver_database_id"].as_str().unwrap(),
            )),
        )
        .unwrap();
        drop(local);
        let mut receiver = Receiver::open_with_retention(
            Path::new(receiver_config["database"].as_str().unwrap()),
            f.receiver.clone(),
            f.source.verifier().clone(),
            serde_json::from_value(receiver_config["limits"].clone()).unwrap(),
            serde_json::from_value(receiver_config["retention"].clone()).unwrap(),
        )
        .unwrap();
        receiver.statistics().unwrap();
        drop(receiver);
        let mut current_installation = f.installation.clone();
        for scope in &mut current_installation.scopes {
            scope.successor_bundle_file = None;
        }
        current_installation.inspect().unwrap();
        let guard = f.database.with_extension("admission.json");
        let complete = return_proof(&guard, &commit.fingerprint().unwrap(), "complete");
        let proof = fs::read(&complete).unwrap();
        write_private_bytes(&complete, b"unrecognized completion");
        assert!(
            Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
                .is_err()
        );
        write_private_bytes(&complete, &proof);
        let plan: Value = serde_json::from_slice(
            &fs::read(return_proof(&guard, &commit.fingerprint().unwrap(), "plan")).unwrap(),
        )
        .unwrap();
        let directory = PathBuf::from(plan["directory"].as_str().unwrap());
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
                .is_err()
        );
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let unknown = directory.join("unplanned-record");
        write_private_bytes(&unknown, b"preserve unknown evidence");
        assert!(
            Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
                .is_err()
        );
        assert_eq!(fs::read(&unknown).unwrap(), b"preserve unknown evidence");
        fs::remove_file(&unknown).unwrap(); // Disposable fixture only.
        drop(
            Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
                .unwrap(),
        );
        eprintln!("runtime, inspection and refusal checks completed: {cipher:?}");
        let cli = quiescence_command(&[
            "machine-rollover-abort-local-complete".into(),
            text(&decision),
            commit.fingerprint().unwrap(),
            text(&artifact_file),
            text(&signer_file),
        ]);
        assert_eq!(cli["source_admission_restored"], true);
        returned_capture_cases(
            &f,
            &current_installation,
            1,
            if repeat { Some(&commit) } else { None },
        );
    }
}

#[test]
fn abort_readiness_blocks_stale_quiescence_without_any_payload_change() {
    use pqc_service::integrity::{
        inspection::transformation::preparation::quiescence::{self as q, abort},
        rollover::ApprovalRole,
    };
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let (f, prepared, next, receiver) = quiescence_fixture(cipher);
        let signers = [
            (&*f.source, ApprovalRole::PreviousApproval),
            (&*next, ApprovalRole::SuccessorPossession),
            (&*f.receiver, ApprovalRole::PreviousApproval),
            (&*receiver, ApprovalRole::SuccessorPossession),
        ];
        let draft = q::Draft::create(&f.installation, prepared, 900).unwrap();
        let approvals = signers
            .iter()
            .map(|(signer, role)| {
                q::Approval::issue(&f.installation, &draft, signer, *role).unwrap()
            })
            .collect();
        let quiescence = q::Permit::collect(&f.installation, draft, approvals).unwrap();
        for source in &quiescence.draft.sources {
            let signer = signers
                .iter()
                .find(|(signer, role)| {
                    signer.scope() == source.component.scope
                        && signer.node_id() == source.component.node_id
                        && *role == ApprovalRole::PreviousApproval
                })
                .unwrap()
                .0;
            quiescence
                .apply(&f.installation, &source.component, signer)
                .unwrap();
        }
        assert!(
            quiescence
                .status(&f.installation)
                .unwrap()
                .complete_quiescence
        );
        let path = f.root.path().join("old-quiescence.json");
        let certificate =
            q::Certificate::finish(&f.installation, quiescence.clone(), &path).unwrap();
        certificate
            .check(&f.installation, &certificate.fingerprint().unwrap())
            .unwrap();
        let draft = abort::Draft::create(
            &f.installation,
            f.installation.clone(),
            quiescence.clone(),
            900,
        )
        .unwrap();
        assert!(!draft.evidence.data_changed_since_capture);
        let approvals = signers
            .iter()
            .map(|(signer, role)| {
                abort::Approval::issue(&f.installation, &draft, signer, *role).unwrap()
            })
            .collect();
        let permit = abort::Permit::collect(&f.installation, draft, approvals).unwrap();
        let source = &permit.draft.evidence.sources[0].source;
        let signer = signers
            .iter()
            .find(|(signer, role)| {
                signer.scope() == source.component.scope
                    && signer.node_id() == source.component.node_id
                    && *role == ApprovalRole::PreviousApproval
            })
            .unwrap()
            .0;
        let before = hashes(f.root.path());
        permit
            .prepare(&f.installation, &source.component, signer)
            .unwrap();
        assert!(quiescence.status(&f.installation).is_err());
        assert!(certificate
            .check(&f.installation, &certificate.fingerprint().unwrap())
            .is_err());
        assert!(q::Certificate::finish(&f.installation, quiescence, &path).is_err());
        assert!(
            !permit
                .preparation_status(&f.installation)
                .unwrap()
                .all_sources_ready
        );
        let after = hashes(f.root.path());
        for (path, digest) in before {
            assert_eq!(after.get(&path), Some(&digest));
        }
    }
}

#[test]
fn quiescence_partial_source_advance_refuses_without_overwriting_newer_state() {
    use pqc_service::integrity::{
        inspection::transformation::{preparation::quiescence as q, Kind},
        rollover::ApprovalRole,
    };
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let (f, prepared, next, receiver) = quiescence_fixture(cipher);
        let draft = q::Draft::create(&f.installation, prepared, 900).unwrap();
        let signers = [
            (&*f.source, ApprovalRole::PreviousApproval),
            (&*next, ApprovalRole::SuccessorPossession),
            (&*f.receiver, ApprovalRole::PreviousApproval),
            (&*receiver, ApprovalRole::SuccessorPossession),
        ];
        let approvals = signers
            .iter()
            .map(|(signer, role)| {
                q::Approval::issue(&f.installation, &draft, signer, *role).unwrap()
            })
            .collect();
        let permit = q::Permit::collect(&f.installation, draft, approvals).unwrap();
        let local = permit
            .draft
            .sources
            .iter()
            .find(|s| s.component.kind == Kind::LocalAudit)
            .unwrap();
        permit
            .apply(&f.installation, &local.component, &f.source)
            .unwrap();
        let receipt = fs::read(local.guard.with_extension("quiescence-receipt.json")).unwrap();
        // The unfenced standalone service can still make a valid signed mutation.
        // Quiescence must reject that changed baseline, not copy old capture bytes
        // over it to make the preparation appear current again.
        let store = Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
            .unwrap();
        store
            .audit(&json!({"operation":"source_advanced_after_partial_quiescence"}))
            .unwrap();
        drop(store);
        let advanced = fs::read(&f.database).unwrap();
        let service = permit
            .draft
            .sources
            .iter()
            .find(|s| s.component.kind == Kind::Service)
            .unwrap();
        let guard = fs::read(&service.guard).unwrap();
        assert!(permit.status(&f.installation).is_err());
        assert!(permit
            .apply(&f.installation, &service.component, &f.source)
            .is_err());
        let certificate = f.root.path().join("must-not-complete.json");
        assert!(q::Certificate::finish(&f.installation, permit.clone(), &certificate).is_err());
        assert!(!certificate.exists());
        assert_eq!(fs::read(&f.database).unwrap(), advanced);
        assert_eq!(fs::read(&service.guard).unwrap(), guard);
        assert_eq!(
            fs::read(local.guard.with_extension("quiescence-receipt.json")).unwrap(),
            receipt
        );
        // Newer, authenticated original-epoch data is valid input to a fresh abort
        // approval, even though the proposed successor capped old signatures at the
        // earlier capture. Ordinary inspection must still refuse the fenced root.
        use q::abort;
        let installation_file = f.root.path().join("abort-original.json");
        write(
            &installation_file,
            &serde_json::to_value(&f.installation).unwrap(),
        );
        let base_file = f.root.path().join("abort-quiescence-permit.json");
        write_private_bytes(&base_file, &serde_json::to_vec(&permit).unwrap());
        let source_secret = f.root.path().join("abort-source-private.json");
        let receiver_secret = f.root.path().join("abort-receiver-private.json");
        write_private_bytes(&source_secret, &f.source_secret);
        write_private_bytes(&receiver_secret, &f.receiver_secret);
        let mut old_source = f.source_config.clone();
        old_source.secret_key_file = source_secret;
        let mut old_receiver = f.receiver_config.clone();
        old_receiver.secret_key_file = receiver_secret;
        let source_config = f.root.path().join("abort-source-config.json");
        let receiver_config = f.root.path().join("abort-receiver-config.json");
        write(&source_config, &serde_json::to_value(&old_source).unwrap());
        write(
            &receiver_config,
            &serde_json::to_value(&old_receiver).unwrap(),
        );
        let unchanged = hashes(f.root.path());
        let text = |path: &Path| path.to_string_lossy().into_owned();
        let return_file = f.root.path().join("abort-draft.json");
        let result = quiescence_command(&[
            "machine-rollover-abort-plan".into(),
            text(&installation_file),
            text(&installation_file),
            text(&base_file),
            "900".into(),
            text(&return_file),
        ]);
        let return_draft = abort::Draft::load(&return_file).unwrap();
        assert_eq!(result["draft_sha384"], return_draft.fingerprint().unwrap());
        assert!(return_draft.evidence.data_changed_since_capture);
        assert_eq!(return_draft.evidence.sources.len(), 3);
        assert!(return_draft.evidence.raft.is_empty());
        let roles = [
            (source_config, "previous-approval"),
            (
                f.root.path().join("q-source-candidate-config.json"),
                "successor-possession",
            ),
            (receiver_config, "previous-approval"),
            (
                f.root.path().join("q-receiver-candidate-config.json"),
                "successor-possession",
            ),
        ];
        let mut return_approvals = Vec::new();
        let mut approval_files = Vec::new();
        for (index, (config, role)) in roles.iter().enumerate() {
            let path = f.root.path().join(format!("abort-approval-{index}.json"));
            quiescence_command(&[
                "machine-rollover-abort-approve".into(),
                text(&installation_file),
                text(&return_file),
                text(config),
                (*role).into(),
                text(&path),
            ]);
            return_approvals.push(abort::Approval::load(&path).unwrap());
            approval_files.push(text(&path));
        }
        assert!(abort::Permit::collect(
            &f.installation,
            return_draft.clone(),
            return_approvals[..3].to_vec()
        )
        .is_err());
        let mut duplicate = return_approvals.clone();
        duplicate.push(return_approvals[0].clone());
        assert!(abort::Permit::collect(&f.installation, return_draft.clone(), duplicate).is_err());
        let mut altered = return_draft.clone();
        altered.evidence.positions[0].content_sha384 = "f".repeat(96);
        assert!(
            abort::Permit::collect(&f.installation, altered, return_approvals.clone()).is_err()
        );
        let mut cross_domain = return_approvals.clone();
        cross_domain[0].proof = permit
            .approvals
            .iter()
            .find(|p| {
                p.scope == cross_domain[0].scope
                    && p.role == cross_domain[0].role
                    && p.proof.node_id == cross_domain[0].proof.node_id
            })
            .unwrap()
            .proof
            .clone();
        assert!(
            abort::Permit::collect(&f.installation, return_draft.clone(), cross_domain).is_err()
        );
        let return_permit =
            abort::Permit::collect(&f.installation, return_draft, return_approvals).unwrap();
        let authorized_file = f.root.path().join("abort-permit.json");
        let mut authorize = vec![
            "machine-rollover-abort-authorize".into(),
            text(&installation_file),
            text(&return_file),
            text(&authorized_file),
        ];
        authorize.extend(approval_files);
        let result = quiescence_command(&authorize);
        assert_eq!(
            result["permit_sha384"],
            return_permit.fingerprint().unwrap()
        );
        let checked = quiescence_command(&[
            "machine-rollover-abort-check".into(),
            text(&installation_file),
            text(&authorized_file),
            return_permit.fingerprint().unwrap(),
        ]);
        assert_eq!(checked["source_admission_restored"], false);
        assert_eq!(checked["successor_activated"], false);
        let verified = return_permit
            .check(&f.installation, &return_permit.fingerprint().unwrap())
            .unwrap();
        assert_eq!(verified.result, "abort_authorized_not_restored");
        assert!(!verified.source_admission_restored && !verified.successor_activated);
        assert!(return_permit
            .check(&f.installation, &"a".repeat(96))
            .is_err());
        assert!(f.installation.inspect().is_err());
        let observed = hashes(f.root.path());
        for (path, digest) in unchanged {
            assert_eq!(observed.get(&path), Some(&digest));
        }
        // A valid but older signed image is still a rollback below this
        // operation's captured minimum. Restore only as fixture cleanup.
        let prior = fs::read(f.root.path().join("q-prior-signed.sqlite")).unwrap();
        fs::write(&f.database, prior).unwrap();
        assert_eq!(
            abort::Draft::create(&f.installation, f.installation.clone(), permit.clone(), 900)
                .err(),
            Some("abort current signed state regressed or changed at the captured position")
        );
        fs::write(&f.database, &advanced).unwrap();
        // An uncertain retirement marker forbids even a new abort draft. Preserve
        // the marker and every current data file rather than repairing the state.
        let retirement = service.guard.with_extension("retirement.pending");
        fs::write(&retirement, b"uncertain retirement").unwrap();
        let preserved = hashes(f.root.path());
        assert!(
            abort::Draft::create(&f.installation, f.installation.clone(), permit.clone(), 900)
                .is_err()
        );
        assert_eq!(hashes(f.root.path()), preserved);
        // Fixture cleanup only: now exercise the separately authorized durable
        // readiness phase. It must not restore admission or alter old payloads.
        fs::remove_file(&retirement).unwrap();
        let original_files = hashes(f.root.path());
        let status = return_permit.preparation_status(&f.installation).unwrap();
        assert!(!status.all_sources_ready);
        assert!(!status.source_admission_restored && !status.successor_activated);
        let commit_path = f.root.path().join("abort-committed.json");
        assert!(abort::preparation::Commit::finish(
            &f.installation,
            return_permit.clone(),
            &commit_path
        )
        .is_err());
        assert!(!commit_path.exists());
        assert!(return_permit
            .prepare(&f.installation, &service.component, &f.receiver)
            .is_err());
        for state in &return_permit.draft.evidence.sources {
            let source = &state.source;
            let signer = if source.component.kind == Kind::Receiver {
                &f.receiver
            } else {
                &f.source
            };
            #[cfg(feature = "test-faults")]
            {
                use abort::preparation::InterruptionPoint;
                let point = match source.component.kind {
                    Kind::Service => InterruptionPoint::StartupIntent,
                    Kind::LocalAudit => InterruptionPoint::Intent,
                    Kind::Receiver => InterruptionPoint::Ready,
                };
                assert_eq!(
                    return_permit
                        .prepare_with_interruption(
                            &f.installation,
                            &source.component,
                            signer,
                            point
                        )
                        .err(),
                    Some("injected abort preparation interruption; preserve evidence")
                );
                if source.component.kind == Kind::Service {
                    assert!(Store::sealed_with_cipher(
                        &f.database,
                        &f.registry,
                        f.cipher,
                        f.source.clone()
                    )
                    .is_err());
                }
                assert!(f.installation.inspect().is_err());
            }
            let ready = return_permit
                .prepare(&f.installation, &source.component, signer)
                .unwrap();
            let path = return_permit.readiness_path(&source.component).unwrap();
            let bytes = fs::read(&path).unwrap();
            assert_eq!(bytes, serde_json::to_vec(&ready).unwrap());
            let again = return_permit
                .prepare(&f.installation, &source.component, signer)
                .unwrap();
            assert_eq!(ready, again);
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        let status = return_permit.preparation_status(&f.installation).unwrap();
        assert!(status.all_sources_ready);
        assert!(status.sources.iter().all(|s| s.startup_blocked && s.ready));
        assert!(!status.source_admission_restored && !status.successor_activated);
        assert!(permit.status(&f.installation).is_err());
        let checked = quiescence_command(&[
            "machine-rollover-abort-status".into(),
            text(&installation_file),
            text(&authorized_file),
        ]);
        assert_eq!(checked["all_sources_ready"], true);
        let repeated = quiescence_command(&[
            "machine-rollover-abort-prepare".into(),
            text(&installation_file),
            text(&authorized_file),
            text(&roles[0].0),
            "service".into(),
            service.component.scope.clone(),
            service.component.node_id.to_string(),
        ]);
        assert_eq!(repeated["source_admission_restored"], false);
        let commit = abort::preparation::Commit::finish(
            &f.installation,
            return_permit.clone(),
            &commit_path,
        )
        .unwrap();
        let commit_bytes = fs::read(&commit_path).unwrap();
        let committed = commit
            .check_prepared(&f.installation, &commit.fingerprint().unwrap())
            .unwrap();
        assert_eq!(committed.result, "abort_committed_not_restored");
        assert!(!committed.source_admission_restored && !committed.successor_activated);
        assert!(commit
            .check_prepared(&f.installation, &"f".repeat(96))
            .is_err());
        let mut incomplete = commit.clone();
        incomplete.receipts.pop();
        assert!(incomplete
            .check_prepared(&f.installation, &incomplete.fingerprint().unwrap())
            .is_err());
        let retry = abort::preparation::Commit::finish(
            &f.installation,
            return_permit.clone(),
            &commit_path,
        )
        .unwrap();
        assert_eq!(retry.fingerprint().unwrap(), commit.fingerprint().unwrap());
        assert_eq!(fs::read(&commit_path).unwrap(), commit_bytes);
        let retried = quiescence_command(&[
            "machine-rollover-abort-commit".into(),
            text(&installation_file),
            text(&authorized_file),
            text(&commit_path),
        ]);
        assert_eq!(retried["commit_sha384"], commit.fingerprint().unwrap());
        let checked = quiescence_command(&[
            "machine-rollover-abort-commit-check".into(),
            text(&installation_file),
            text(&commit_path),
            commit.fingerprint().unwrap(),
        ]);
        assert_eq!(checked["result"], "abort_committed_not_restored");
        assert_eq!(checked["source_admission_restored"], false);
        fs::write(&commit_path, b"partial decision").unwrap();
        assert!(abort::preparation::Commit::finish(
            &f.installation,
            return_permit.clone(),
            &commit_path
        )
        .is_err());
        assert_eq!(fs::read(&commit_path).unwrap(), b"partial decision");
        write_private_bytes(&commit_path, &commit_bytes);
        for (path, digest) in original_files {
            assert_eq!(hashes(f.root.path()).get(&path), Some(&digest));
        }
        assert!(return_permit
            .check(&f.installation, &return_permit.fingerprint().unwrap())
            .is_err());
        assert!(
            Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
                .is_err()
        );
        // Removing or corrupting a required startup blocker is never repaired
        // implicitly; unknown receipts and uncertain retirement also refuse.
        let primary = service.guard.with_extension("pending");
        let bytes = fs::read(&primary).unwrap();
        fs::remove_file(&primary).unwrap();
        assert!(return_permit.preparation_status(&f.installation).is_err());
        write_private_bytes(&primary, &bytes);
        let path = return_permit.readiness_path(&service.component).unwrap();
        let ready_bytes = fs::read(&path).unwrap();
        let mut changed: Value = serde_json::from_slice(&ready_bytes).unwrap();
        changed["ready_at"] = json!(0);
        write_private_bytes(&path, &serde_json::to_vec(&changed).unwrap());
        assert!(return_permit.preparation_status(&f.installation).is_err());
        // Same signer, epoch and purpose cannot reuse an approval signature as
        // a ready signature: the readiness domain and exact intent are bound.
        let mut changed: Value = serde_json::from_slice(&ready_bytes).unwrap();
        let approval = return_permit
            .approvals
            .iter()
            .find(|approval| {
                approval.scope == service.component.scope
                    && approval.proof.node_id == service.component.node_id
                    && approval.role == ApprovalRole::PreviousApproval
            })
            .unwrap();
        changed["proof"] = serde_json::to_value(&approval.proof).unwrap();
        write_private_bytes(&path, &serde_json::to_vec(&changed).unwrap());
        assert!(return_permit.preparation_status(&f.installation).is_err());
        write_private_bytes(&path, &ready_bytes);
        assert!(
            return_permit
                .preparation_status(&f.installation)
                .unwrap()
                .all_sources_ready
        );
        fs::write(&retirement, b"uncertain retirement").unwrap();
        let preserved = hashes(f.root.path());
        assert!(return_permit.preparation_status(&f.installation).is_err());
        assert_eq!(hashes(f.root.path()), preserved);
    }
}

#[test]
fn retirement_selects_terminal_forward_path_and_preserves_all_payloads() {
    use pqc_service::integrity::inspection::transformation::{Component, Kind};
    use pqc_service::integrity::{
        inspection::transformation::preparation::quiescence::{self as q, abort, retirement as r},
        rollover::ApprovalRole,
    };
    let text = |path: &Path| path.to_str().unwrap().to_owned();
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        eprintln!("retirement workflow starting: {cipher:?}");
        let (f, prepared, next, next_receiver) = quiescence_fixture(cipher);
        let signers = [
            (&*f.source, ApprovalRole::PreviousApproval),
            (&*next, ApprovalRole::SuccessorPossession),
            (&*f.receiver, ApprovalRole::PreviousApproval),
            (&*next_receiver, ApprovalRole::SuccessorPossession),
        ];
        let draft = q::Draft::create(&f.installation, prepared, 900).unwrap();
        let approvals = signers
            .iter()
            .map(|(s, role)| q::Approval::issue(&f.installation, &draft, s, *role).unwrap())
            .collect();
        let quiescence = q::Permit::collect(&f.installation, draft, approvals).unwrap();
        let owner = |component: &Component| {
            if component.scope == f.source.scope() {
                &*f.source
            } else {
                &*f.receiver
            }
        };
        for source in &quiescence.draft.sources {
            quiescence
                .apply(&f.installation, &source.component, owner(&source.component))
                .unwrap();
        }
        let certificate_file = f.root.path().join("retirement-quiescence.json");
        let certificate =
            q::Certificate::finish(&f.installation, quiescence.clone(), &certificate_file).unwrap();
        let service = quiescence
            .draft
            .sources
            .iter()
            .find(|s| s.component.kind == Kind::Service)
            .unwrap();
        let installation_file = f.root.path().join("retirement-installation.json");
        write_private_bytes(
            &installation_file,
            &serde_json::to_vec(&f.installation).unwrap(),
        );
        let signer_key = f.root.path().join("retirement-machine-private.json");
        write_private_bytes(&signer_key, &f.source_secret);
        let mut signer_config = f.source_config.clone();
        signer_config.secret_key_file = signer_key;
        let signer_file = f.root.path().join("retirement-machine.json");
        write_private_bytes(&signer_file, &serde_json::to_vec(&signer_config).unwrap());
        let draft_file = f.root.path().join("retirement-draft.json");
        let plan = quiescence_command(&[
            "machine-rollover-retire-plan".into(),
            text(&installation_file),
            text(&certificate_file),
            "900".into(),
            text(&draft_file),
        ]);
        let draft = r::Draft::load(&draft_file).unwrap();
        assert_eq!(plan["draft_sha384"], draft.fingerprint().unwrap());
        assert!(r::Approval::issue(
            &f.installation,
            &draft,
            &f.source,
            ApprovalRole::SuccessorPossession
        )
        .is_err());
        let first_approval = f.root.path().join("retirement-approval-0.json");
        quiescence_command(&[
            "machine-rollover-retire-approve".into(),
            text(&installation_file),
            text(&draft_file),
            text(&signer_file),
            "previous-approval".into(),
            text(&first_approval),
        ]);
        let mut approvals = vec![r::Approval::load(&first_approval).unwrap()];
        for (signer, role) in &signers[1..] {
            approvals.push(r::Approval::issue(&f.installation, &draft, signer, *role).unwrap());
        }
        assert!(
            r::Permit::collect(&f.installation, draft.clone(), approvals[..3].to_vec()).is_err()
        );
        let mut duplicate = approvals.clone();
        duplicate.push(approvals[0].clone());
        assert!(r::Permit::collect(&f.installation, draft.clone(), duplicate).is_err());
        let mut altered = draft.clone();
        altered.nonce = "a".repeat(64);
        assert!(r::Permit::collect(&f.installation, altered, approvals.clone()).is_err());
        let mut expired = draft.clone();
        expired.expires_at = expired.created_at + 1;
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(
            r::Approval::issue(
                &f.installation,
                &expired,
                &f.source,
                ApprovalRole::PreviousApproval
            )
            .err(),
            Some("retirement authorization time or nonce is invalid")
        );
        let competing_draft = r::Draft::create(&f.installation, certificate.clone(), 900).unwrap();
        let competing_approvals = signers
            .iter()
            .map(|(s, role)| {
                r::Approval::issue(&f.installation, &competing_draft, s, *role).unwrap()
            })
            .collect();
        let competing =
            r::Permit::collect(&f.installation, competing_draft, competing_approvals).unwrap();
        let permit_file = f.root.path().join("retirement-permit.json");
        let mut authorize = vec![
            "machine-rollover-retire-authorize".into(),
            text(&installation_file),
            text(&draft_file),
            text(&permit_file),
        ];
        for (i, approval) in approvals.iter().enumerate() {
            let path = f.root.path().join(format!("retirement-approval-{i}.json"));
            if i != 0 {
                write_private_bytes(&path, &serde_json::to_vec(approval).unwrap());
            }
            authorize.push(text(&path));
        }
        let authorized = quiescence_command(&authorize);
        let permit = r::Permit::load(&permit_file).unwrap();
        assert_eq!(authorized["permit_sha384"], permit.fingerprint().unwrap());
        assert!(!permit.status(&f.installation).unwrap().selection_started);
        let output = f.root.path().join("retirement-certificate.json");
        assert_eq!(
            r::Certificate::finish(&f.installation, permit.clone(), &output).err(),
            Some("retirement certificate requires every source receipt")
        );
        assert!(!output.exists());
        let payload = fs::read(&f.database).unwrap();
        fs::write(&f.database, b"altered prepared data").unwrap();
        assert!(permit
            .apply(&f.installation, &service.component, &f.source)
            .is_err());
        assert_eq!(fs::read(&f.database).unwrap(), b"altered prepared data");
        fs::write(&f.database, &payload).unwrap(); // Disposable fixture only.
        let unknown = service.guard.with_extension("retirement-undeclared.json");
        write_private_bytes(&unknown, b"unknown retirement evidence");
        assert!(permit.status(&f.installation).is_err());
        assert_eq!(fs::read(&unknown).unwrap(), b"unknown retirement evidence");
        fs::remove_file(&unknown).unwrap(); // Disposable fixture only.
        let before = hashes(f.root.path());
        assert!(permit
            .apply(&f.installation, &service.component, &f.receiver)
            .is_err());
        #[cfg(feature = "test-faults")]
        {
            assert!(permit
                .apply_with_interruption(
                    &f.installation,
                    &service.component,
                    &f.source,
                    r::InterruptionPoint::SelectionMarker(0)
                )
                .is_err());
            let status = permit.status(&f.installation).unwrap();
            assert!(
                status.selection_started
                    && !status.all_sources_selected
                    && !status.complete_retirement
            );
            let selected_before = hashes(f.root.path());
            assert!(competing
                .apply(&f.installation, &service.component, &f.source)
                .is_err());
            assert_eq!(hashes(f.root.path()), selected_before);
            let marker_file = quiescence.draft.sources[0]
                .guard
                .with_extension("retirement.pending");
            let marker_bytes = fs::read(&marker_file).unwrap();
            let mut modified: Value = serde_json::from_slice(&marker_bytes).unwrap();
            modified["selection"]["proof"]["sequence"] = json!(999);
            let modified_bytes = serde_json::to_vec(&modified).unwrap();
            write_private_bytes(&marker_file, &modified_bytes);
            assert!(permit.status(&f.installation).is_err());
            assert_eq!(fs::read(&marker_file).unwrap(), modified_bytes);
            write_private_bytes(&marker_file, &marker_bytes); // Disposable fixture only.
            for source in &quiescence.draft.sources {
                let guard: pqc_service::admission::Guard =
                    serde_json::from_slice(&fs::read(&source.guard).unwrap()).unwrap();
                assert_eq!(guard.content.phase, pqc_service::admission::Phase::Quiesced);
            }
            assert!(abort::Draft::create(
                &f.installation,
                f.installation.clone(),
                quiescence.clone(),
                900
            )
            .is_err());
            for point in [
                r::InterruptionPoint::GuardStaged,
                r::InterruptionPoint::GuardPublished,
                r::InterruptionPoint::ReceiptPublished,
            ] {
                assert!(permit
                    .apply_with_interruption(&f.installation, &service.component, &f.source, point)
                    .is_err());
                assert!(permit.status(&f.installation).unwrap().all_sources_selected);
            }
        }
        let receipt = permit
            .apply(&f.installation, &service.component, &f.source)
            .unwrap();
        let selected_state = hashes(f.root.path());
        assert!(competing
            .apply(&f.installation, &service.component, &f.source)
            .is_err());
        assert_eq!(hashes(f.root.path()), selected_state);

        assert_eq!(
            receipt.fingerprint().unwrap(),
            permit
                .apply(&f.installation, &service.component, &f.source)
                .unwrap()
                .fingerprint()
                .unwrap()
        );
        let applied = quiescence_command(&[
            "machine-rollover-retire-apply".into(),
            text(&installation_file),
            text(&permit_file),
            "service".into(),
            service.component.scope.clone(),
            service.component.node_id.to_string(),
            text(&signer_file),
        ]);
        assert_eq!(applied["receipt_sha384"], receipt.fingerprint().unwrap());
        let status = quiescence_command(&[
            "machine-rollover-retire-status".into(),
            text(&installation_file),
            text(&permit_file),
        ]);
        assert_eq!(status["all_sources_selected"], true);
        assert_eq!(status["complete_retirement"], false);
        assert!(quiescence.status(&f.installation).is_err());
        assert!(certificate
            .check(&f.installation, &certificate.fingerprint().unwrap())
            .is_err());
        for source in &quiescence.draft.sources {
            permit
                .apply(&f.installation, &source.component, owner(&source.component))
                .unwrap();
        }
        assert!(permit.status(&f.installation).unwrap().complete_retirement);
        assert!(r::Certificate::finish(
            &f.installation,
            permit.clone(),
            &f.database
                .parent()
                .unwrap()
                .join("forbidden-certificate.json")
        )
        .is_err());
        write_private_bytes(&output, b"conflicting retirement certificate");
        assert!(r::Certificate::finish(&f.installation, permit.clone(), &output).is_err());
        assert_eq!(
            fs::read(&output).unwrap(),
            b"conflicting retirement certificate"
        );
        fs::remove_file(&output).unwrap(); // Disposable fixture only.
        let finished = quiescence_command(&[
            "machine-rollover-retire-finish".into(),
            text(&installation_file),
            text(&permit_file),
            text(&output),
        ]);
        let complete = r::Certificate::load(&output).unwrap();
        assert_eq!(
            finished["certificate_sha384"],
            complete.fingerprint().unwrap()
        );
        let saved = fs::read(&output).unwrap();
        r::Certificate::finish(&f.installation, permit.clone(), &output).unwrap();
        assert_eq!(fs::read(&output).unwrap(), saved);
        assert!(complete.check(&f.installation, &"f".repeat(96)).is_err());
        let checked = quiescence_command(&[
            "machine-rollover-retire-check".into(),
            text(&installation_file),
            text(&output),
            complete.fingerprint().unwrap(),
        ]);
        assert_eq!(checked["complete_retirement"], true);
        assert_eq!(checked["successor_activated"], false);
        let configuration_authorization = successor_configuration_authorization(
            &f,
            &complete,
            &installation_file,
            &output,
            &next,
            &next_receiver,
        );
        let credential_observations = successor_credential_preflight_cases(
            &f,
            &configuration_authorization,
            &next,
            &next_receiver,
        );
        assert!(
            Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone())
                .is_err()
        );
        let descriptor: pqc_service::local_audit::Descriptor =
            serde_json::from_slice(&fs::read(&f.local).unwrap()).unwrap();
        let publisher: Value = serde_json::from_slice(&fs::read(&f.publisher).unwrap()).unwrap();
        assert!(LocalOutbox::open(
            &descriptor,
            f.source.clone(),
            f.cipher,
            Some((
                f.receiver.verifier(),
                publisher["receiver_database_id"].as_str().unwrap()
            ))
        )
        .is_err());
        let config: Value =
            serde_json::from_slice(&fs::read(&f.installation.receivers[0].file).unwrap()).unwrap();
        assert!(Receiver::open_with_retention(
            Path::new(config["database"].as_str().unwrap()),
            f.receiver.clone(),
            f.source.verifier().clone(),
            serde_json::from_value(config["limits"].clone()).unwrap(),
            serde_json::from_value(config["retention"].clone()).unwrap()
        )
        .is_err());
        assert!(abort::Draft::create(
            &f.installation,
            f.installation.clone(),
            quiescence.clone(),
            900
        )
        .is_err());
        // An older signed genesis guard must not bypass retained retirement.
        let retired_guard = fs::read(&service.guard).unwrap();
        let pending = service.guard.with_extension("pending");
        let retained_pending = f.root.path().join("retained-quiescence-pending");
        fs::rename(&pending, &retained_pending).unwrap();
        write_private_bytes(
            &service.guard,
            &serde_json::to_vec(&service.before).unwrap(),
        );
        assert_eq!(
            Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone()).err(),
            Some("genesis guard retains lifecycle evidence; explicit recovery required")
        );
        write_private_bytes(&service.guard, &retired_guard);
        fs::rename(&retained_pending, &pending).unwrap(); // Disposable fixture only.
        complete
            .check(&f.installation, &complete.fingerprint().unwrap())
            .unwrap();
        let after = hashes(f.root.path());
        for (path, digest) in before {
            if !quiescence.draft.sources.iter().any(|s| s.guard == path) {
                assert_eq!(
                    after.get(&path),
                    Some(&digest),
                    "unexpected retirement write: {}",
                    path.display()
                );
            }
        }
        use r::public::PinnedRole;
        let certificate_sha = complete.fingerprint().unwrap();
        for (role, trust) in [
            (PinnedRole::Original, f.source.verifier()),
            (PinnedRole::Successor, next.verifier()),
        ] {
            let proof = complete
                .check_public(
                    &certificate_sha,
                    trust,
                    &service.component,
                    f.source.audit_recipient().id(),
                    role,
                )
                .unwrap();
            assert_eq!(
                proof.retirement_receipts_verified,
                quiescence.draft.sources.len()
            );
            assert!(
                !proof.actual_sources_inspected
                    && !proof.root_custody_established
                    && !proof.successor_activated
            );
        }
        assert!(complete
            .check_public(
                &certificate_sha,
                f.receiver.verifier(),
                &service.component,
                f.source.audit_recipient().id(),
                PinnedRole::Original
            )
            .is_err());
        assert!(complete
            .check_public(
                &certificate_sha,
                f.source.verifier(),
                &service.component,
                f.source.audit_recipient().id(),
                PinnedRole::Successor
            )
            .is_err());
        assert!(complete
            .check_public(
                &certificate_sha,
                f.source.verifier(),
                &service.component,
                &"f".repeat(96),
                PinnedRole::Original
            )
            .is_err());
        let mut modified = serde_json::to_value(&complete).unwrap();
        modified["selection"]["proof"]["sequence"] = json!(999);
        let modified: r::Certificate = serde_json::from_value(modified).unwrap();
        assert!(modified
            .check_public(
                &modified.fingerprint().unwrap(),
                f.source.verifier(),
                &service.component,
                f.source.audit_recipient().id(),
                PinnedRole::Original
            )
            .is_err());
        let public_root = tempfile::tempdir().unwrap();
        let public_keys = public_root.path().join("machine-trust.json");
        write_private_bytes(
            &public_keys,
            &fs::read(&f.source_config.trusted_keys_file).unwrap(),
        );
        let verification = public_root.path().join("verification.json");
        write_private_bytes(
            &verification,
            &serde_json::to_vec(&pqc_service::integrity::VerificationConfig {
                scope: f.source.scope().into(),
                trusted_keys_file: public_keys,
            })
            .unwrap(),
        );
        let local_scope = f
            .installation
            .scopes
            .iter()
            .find(|scope| {
                scope.recipient_id == f.source.audit_recipient().id()
                    && Bundle::load(&scope.bundle_file, &scope.original_anchor_sha384)
                        .unwrap()
                        .genesis
                        .scope
                        == f.source.scope()
            })
            .unwrap();
        let successor_bundle = Bundle::load(
            local_scope.successor_bundle_file.as_ref().unwrap(),
            &local_scope.original_anchor_sha384,
        )
        .unwrap();
        let successor_keys = public_root.path().join("successor-trust.json");
        write_private_bytes(
            &successor_keys,
            &serde_json::to_vec(&successor_bundle.transitions.last().unwrap().next).unwrap(),
        );
        let successor_verification = public_root.path().join("successor-verification.json");
        write_private_bytes(
            &successor_verification,
            &serde_json::to_vec(&pqc_service::integrity::VerificationConfig {
                scope: next.scope().into(),
                trusted_keys_file: successor_keys,
            })
            .unwrap(),
        );
        let recipient = public_root.path().join("recipient.json");
        write_private_bytes(
            &recipient,
            &f.source.audit_recipient().public_document().unwrap(),
        );
        let public_certificate = public_root.path().join("retirement.json");
        write_private_bytes(&public_certificate, &serde_json::to_vec(&complete).unwrap());
        let public_configuration = public_root.path().join("configuration-authorization.json");
        write_private_bytes(
            &public_configuration,
            &serde_json::to_vec(&configuration_authorization).unwrap(),
        );
        let configuration_sha = configuration_authorization.fingerprint().unwrap();
        let credential_observation = credential_observations
            .iter()
            .find(|o| o.content.component.kind == Kind::Service)
            .unwrap();
        let public_observation = public_root.path().join("credential-observation.json");
        write_private_bytes(
            &public_observation,
            &serde_json::to_vec(credential_observation).unwrap(),
        );
        let moved = f.root.path().with_extension("retirement-public-offline");
        assert!(!moved.exists());
        fs::rename(f.root.path(), &moved).unwrap();
        let unavailable = !f.database.exists();
        let offline = complete.check_public(
            &certificate_sha,
            next.verifier(),
            &service.component,
            f.source.audit_recipient().id(),
            PinnedRole::Successor,
        );
        let configuration_offline = configuration_authorization.check_public(
            &configuration_sha,
            next.verifier(),
            &service.component,
            next.audit_recipient().id(),
        );
        let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
        command.args([
            "machine-rollover-successor-config-public-check".into(),
            text(&public_configuration),
            configuration_sha,
            text(&successor_verification),
            text(&recipient),
            "service".into(),
            service.component.scope.clone(),
            service.component.node_id.to_string(),
        ]);
        if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
            command.arg("--insecure-development");
        }
        let configuration_cli_offline = command.output();
        let credential_offline = credential_observation.check_public(
            &configuration_authorization,
            &configuration_authorization.fingerprint().unwrap(),
            next.verifier(),
            &service.component,
            next.audit_recipient().id(),
            &credential_observation.content.nonce,
        );
        let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
        command.args([
            "machine-rollover-successor-credentials-public-check".into(),
            text(&public_configuration),
            configuration_authorization.fingerprint().unwrap(),
            text(&public_observation),
            credential_observation.content.nonce.clone(),
            text(&successor_verification),
            text(&recipient),
            "service".into(),
            service.component.scope.clone(),
            service.component.node_id.to_string(),
        ]);
        if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
            command.arg("--insecure-development");
        }
        let credential_cli_offline = command.output();
        let mut public_results = Vec::new();
        for (role, config) in [
            ("original", &verification),
            ("successor", &successor_verification),
        ] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
            command.args([
                "machine-rollover-retire-public-check".into(),
                text(&public_certificate),
                certificate_sha.clone(),
                text(config),
                text(&recipient),
                role.into(),
                "service".into(),
                service.component.scope.clone(),
                service.component.node_id.to_string(),
            ]);
            if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
                command.arg("--insecure-development");
            }
            public_results.push((role, command.output()));
        }
        fs::rename(&moved, f.root.path()).unwrap(); // Disposable fixture cleanup before assertions.
        assert!(unavailable);
        offline.unwrap();
        let credential = credential_offline.unwrap();
        assert!(
            !credential.private_files_opened
                && !credential.data_root_custody_established
                && !credential.ready
                && !credential.activated
        );
        let credential = credential_cli_offline.unwrap();
        assert!(
            credential.status.success(),
            "{}",
            String::from_utf8_lossy(&credential.stderr)
        );
        let credential: Value = serde_json::from_slice(&credential.stdout).unwrap();
        assert_eq!(credential["private_files_opened"], false);
        assert_eq!(credential["ready"], false);
        let public = configuration_offline.unwrap();
        assert!(
            public.configuration_authorized
                && !public.actual_sources_inspected
                && !public.private_credentials_verified
                && !public.ready
                && !public.activated
        );
        let output = configuration_cli_offline.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let public: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(public["configuration_authorized"], true);
        assert_eq!(public["actual_sources_inspected"], false);
        assert_eq!(public["private_credentials_verified"], false);
        assert_eq!(public["ready"], false);
        assert_eq!(public["activated"], false);
        for (role, result) in public_results {
            let output = result.unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let proof: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(proof["pinned_role"], role);
            assert_eq!(proof["actual_sources_inspected"], false);
            assert_eq!(proof["root_custody_established"], false);
            assert_eq!(proof["successor_activated"], false);
        }
        successor_local_readiness_cases(&f, &configuration_authorization, &next, &next_receiver);
        eprintln!("retirement workflow completed: {cipher:?}");
    }
}

fn successor_local_readiness_cases(
    f: &Fixture,
    permit: &pqc_service::integrity::inspection::transformation::preparation::successor_configuration::authorization::Permit,
    next: &Arc<Identity>,
    next_receiver: &Arc<Identity>,
) {
    use pqc_service::integrity::inspection::transformation::{
        preparation::successor_configuration::readiness::Ready, Kind,
    };
    let prepared = &permit
        .draft
        .retirement
        .permit
        .draft
        .quiescence
        .permit
        .draft
        .prepared;
    let sha = permit.fingerprint().unwrap();
    let service: Value =
        serde_json::from_slice(&fs::read(&permit.draft.proposed.services[0].file).unwrap())
            .unwrap();
    for field in ["socket", "operator_socket"] {
        let parent = Path::new(service[field].as_str().unwrap())
            .parent()
            .unwrap();
        fs::create_dir_all(parent).unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let public_root = tempfile::tempdir().unwrap();
    let permit_file = public_root.path().join("configuration-permit.json");
    write_private_bytes(&permit_file, &serde_json::to_vec(permit).unwrap());
    let text = |p: &Path| p.to_str().unwrap().to_owned();
    let mut receipts = Vec::new();
    for entry in &prepared.draft.evidence.components {
        let component = &entry.component;
        let owner = if component.kind == Kind::Receiver {
            next_receiver
        } else {
            next
        };
        let configuration = match component.kind {
            Kind::Service | Kind::LocalAudit => &permit.draft.proposed.services[0].file,
            Kind::Receiver => &permit.draft.proposed.receivers[0].file,
        };
        let root = &entry.directory.path;
        let kind_name = match component.kind {
            Kind::Service => "service",
            Kind::LocalAudit => "local-audit",
            Kind::Receiver => "receiver",
        };
        let candidate_file = f.root.path().join(if component.kind == Kind::Receiver {
            "q-receiver-candidate-config.json"
        } else {
            "q-source-candidate-config.json"
        });
        let candidate: Value = serde_json::from_slice(&fs::read(candidate_file).unwrap()).unwrap();
        let trust_file = public_root.path().join(format!("{kind_name}-trust.json"));
        write_private_bytes(
            &trust_file,
            &fs::read(candidate["trusted_keys_file"].as_str().unwrap()).unwrap(),
        );
        let verification_file = public_root
            .path()
            .join(format!("{kind_name}-verification.json"));
        write_private_bytes(
            &verification_file,
            &serde_json::to_vec(&pqc_service::integrity::VerificationConfig {
                scope: component.scope.clone(),
                trusted_keys_file: trust_file,
            })
            .unwrap(),
        );
        let recipient_file = public_root
            .path()
            .join(format!("{kind_name}-recipient.json"));
        write_private_bytes(
            &recipient_file,
            &owner.audit_recipient().public_document().unwrap(),
        );
        let mut local_args = vec![
            "machine-rollover-successor-ready-status".into(),
            text(&permit_file),
            sha.clone(),
            text(&verification_file),
            text(&recipient_file),
            kind_name.into(),
            component.scope.clone(),
            component.node_id.to_string(),
            text(configuration),
        ];
        let status = quiescence_command(&local_args);
        assert_eq!(status["ready"], false);
        assert_eq!(status["selection_retained"], false);
        assert_eq!(status["activated"], false);
        let before = hashes(f.root.path());
        assert!(permit
            .prepare_local_successor(
                &sha,
                f.source.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        assert!(permit
            .prepare_local_successor(
                &sha,
                owner.verifier(),
                component,
                &"f".repeat(96),
                configuration
            )
            .is_err());
        assert_eq!(hashes(f.root.path()), before);
        if component.kind != Kind::Receiver {
            let occupied = Path::new(service["operator_socket"].as_str().unwrap());
            write_private_bytes(occupied, b"preserve occupied endpoint");
            assert!(permit
                .prepare_local_successor(
                    &sha,
                    owner.verifier(),
                    component,
                    owner.audit_recipient().id(),
                    configuration
                )
                .is_err());
            assert_eq!(fs::read(occupied).unwrap(), b"preserve occupied endpoint");
            assert!(!root.join("successor-selection.intent.json").exists());
            fs::remove_file(occupied).unwrap(); // Disposable fixture only.
        }
        let unknown = root.join("unknown-readiness-evidence");
        write_private_bytes(&unknown, b"preserve");
        assert!(permit
            .prepare_local_successor(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        assert_eq!(fs::read(&unknown).unwrap(), b"preserve");
        assert!(!root.join("successor-selection.intent.json").exists());
        fs::remove_file(&unknown).unwrap(); // Disposable fixture only.
        let runtime_lock = root.join(match component.kind {
            Kind::Service => "store.sqlite.lock",
            Kind::LocalAudit => "denials.lock",
            Kind::Receiver => "archive.audit.lock",
        });
        let held = fs::File::open(runtime_lock).unwrap();
        fs2::FileExt::try_lock_exclusive(&held).unwrap();
        assert!(permit
            .prepare_local_successor(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        drop(held);
        assert_eq!(hashes(f.root.path()), before);
        let payload = root.join(match component.kind {
            Kind::Service => "store.sqlite",
            Kind::LocalAudit => "denials.json",
            Kind::Receiver => "archive.sqlite",
        });
        let saved = fs::read(&payload).unwrap();
        write_private_bytes(&payload, b"tampered local payload");
        assert!(permit
            .prepare_local_successor(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        assert!(!root.join("successor-selection.intent.json").exists());
        write_private_bytes(&payload, &saved); // Disposable fixture only.
                                               // Component-local readiness must not gather capture or other node data.
        let mut moved = Vec::new();
        for other in &prepared.draft.evidence.components {
            if other.component != *component {
                let to = other.directory.path.with_extension("readiness-unavailable");
                fs::rename(&other.directory.path, &to).unwrap();
                moved.push((other.directory.path.clone(), to));
            }
        }
        let capture = &prepared.draft.permit.plan.capture.plan.root;
        let hidden = capture.with_extension("readiness-unavailable");
        fs::rename(capture, &hidden).unwrap();
        moved.push((capture.clone(), hidden));
        #[cfg(feature = "test-faults")]
        {
            use pqc_service::integrity::inspection::transformation::preparation::successor_configuration::readiness::InterruptionPoint;
            for point in [
                InterruptionPoint::Intent,
                InterruptionPoint::GuardTemporary,
                InterruptionPoint::Guard,
                InterruptionPoint::Pin,
                InterruptionPoint::Receipt,
            ] {
                assert_eq!(
                    permit
                        .prepare_local_successor_with_interruption(
                            &sha,
                            owner.verifier(),
                            component,
                            owner.audit_recipient().id(),
                            configuration,
                            point
                        )
                        .err(),
                    Some("injected successor readiness interruption; preserve evidence")
                );
                let intent: Value = serde_json::from_slice(
                    &fs::read(root.join("successor-selection.intent.json")).unwrap(),
                )
                .unwrap();
                assert!(serde_json::from_value::<Ready>(intent.clone()).is_err());
                let mut forged = intent.clone();
                forged["ready_at"] = forged["selection"]["content"]["selected_at"].clone();
                forged["proof"] = forged["selection"]["proof"].clone();
                let forged: Ready = serde_json::from_value(forged).unwrap();
                assert!(forged
                    .check_public(
                        permit,
                        &sha,
                        owner.verifier(),
                        component,
                        owner.audit_recipient().id()
                    )
                    .is_err());
                let status = permit
                    .local_successor_status(
                        &sha,
                        owner.verifier(),
                        component,
                        owner.audit_recipient().id(),
                        configuration,
                    )
                    .unwrap();
                assert!(status.selection_retained && !status.activated);
                assert_eq!(status.ready, point == InterruptionPoint::Receipt);
                assert_eq!(
                    status.selected_guard_present,
                    matches!(
                        point,
                        InterruptionPoint::Guard
                            | InterruptionPoint::Pin
                            | InterruptionPoint::Receipt
                    )
                );
                assert_eq!(
                    status.pin_present,
                    matches!(point, InterruptionPoint::Pin | InterruptionPoint::Receipt)
                );
            }
        }
        let result = permit.prepare_local_successor(
            &sha,
            owner.verifier(),
            component,
            owner.audit_recipient().id(),
            configuration,
        );
        for (from, to) in moved.into_iter().rev() {
            fs::rename(to, from).unwrap();
        }
        let ready = result.unwrap();
        assert_eq!(ready.selection.content.component, *component);
        assert_eq!(
            serde_json::to_value(&ready.guard).unwrap()["content"]["phase"],
            "successor-ready"
        );
        let all = hashes(f.root.path());
        let retry = permit
            .prepare_local_successor(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration,
            )
            .unwrap();
        assert_eq!(retry.fingerprint().unwrap(), ready.fingerprint().unwrap());
        assert_eq!(hashes(f.root.path()), all);
        let status = quiescence_command(&local_args);
        assert_eq!(status["ready"], true);
        assert_eq!(status["selected_guard_present"], true);
        assert_eq!(status["activated"], false);
        local_args[0] = "machine-rollover-successor-ready-prepare".into();
        let completed = quiescence_command(&local_args);
        assert_eq!(completed["ready_sha384"], ready.fingerprint().unwrap());
        assert_eq!(completed["activated"], false);
        assert_eq!(hashes(f.root.path()), all);
        let public = ready
            .check_public(
                permit,
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
            )
            .unwrap();
        assert!(public.local_readiness_attested);
        assert!(
            !public.current_custody_verified && !public.private_files_opened && !public.activated
        );
        let mut modified = serde_json::to_value(&ready).unwrap();
        modified["selection"]["content"]["configuration_sha384"] = json!("f".repeat(96));
        let modified: Ready = serde_json::from_value(modified).unwrap();
        assert!(modified
            .check_public(
                permit,
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id()
            )
            .is_err());
        // A staged-guard replay cannot silently select a different operation or
        // become a successful completion while the retained pin/receipt remain.
        let guard = root.join(match component.kind {
            Kind::Service => "store.admission.json",
            Kind::LocalAudit => "denials.admission.json",
            Kind::Receiver => "archive.admission.json",
        });
        let active_ready_bytes = fs::read(&guard).unwrap();
        write_private_bytes(
            &guard,
            &serde_json::to_vec(&ready.selection.content.staged_guard).unwrap(),
        );
        assert!(permit
            .prepare_local_successor(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        write_private_bytes(&guard, &active_ready_bytes); // Disposable fixture only.
        assert_eq!(hashes(f.root.path()), all);
        let pin = root.join("successor-selection.pin.json");
        let saved = fs::read(&pin).unwrap();
        write_private_bytes(&pin, b"conflicting retained pin");
        assert!(permit
            .prepare_local_successor(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        assert_eq!(fs::read(&pin).unwrap(), b"conflicting retained pin");
        write_private_bytes(&pin, &saved); // Disposable fixture only.
        for (path, hash) in before {
            if path.canonicalize().unwrap() != guard {
                assert_eq!(
                    hashes(f.root.path()).get(&path),
                    Some(&hash),
                    "unexpected readiness write: {}",
                    path.display()
                );
            }
        }
        let public_receipt = public_root.path().join(format!("{kind_name}-ready.json"));
        write_private_bytes(&public_receipt, &serde_json::to_vec(&ready).unwrap());
        let public_args = vec![
            "machine-rollover-successor-ready-public-check".into(),
            text(&permit_file),
            sha.clone(),
            text(&public_receipt),
            ready.fingerprint().unwrap(),
            text(&verification_file),
            text(&recipient_file),
            kind_name.into(),
            component.scope.clone(),
            component.node_id.to_string(),
        ];
        let verified = quiescence_command(&public_args);
        assert_eq!(verified["local_readiness_attested"], true);
        assert_eq!(verified["current_custody_verified"], false);
        receipts.push((ready, owner, public_args));
    }
    // Public verification opens none of the original, prepared or configuration paths.
    let hidden = f.root.path().with_extension("readiness-public-unavailable");
    fs::rename(f.root.path(), &hidden).unwrap();
    let results: Vec<_> = receipts
        .iter()
        .map(|(ready, owner, _)| {
            ready.check_public(
                permit,
                &sha,
                owner.verifier(),
                &ready.selection.content.component,
                owner.audit_recipient().id(),
            )
        })
        .collect();
    let cli_results: Vec<_> = receipts
        .iter()
        .map(|(_, _, args)| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
            command.args(args);
            if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
                command.arg("--insecure-development");
            }
            command.output()
        })
        .collect();
    fs::rename(hidden, f.root.path()).unwrap();
    for result in results {
        assert!(!result.unwrap().activated);
    }
    for result in cli_results {
        let output = result.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["current_custody_verified"], false);
        assert_eq!(value["activated"], false);
    }
    let source_args = &receipts
        .iter()
        .find(|(r, _, _)| r.selection.content.component.kind == Kind::Service)
        .unwrap()
        .2;
    successor_activation_cases(
        f,
        permit,
        next,
        next_receiver,
        receipts.iter().map(|(ready, _, _)| ready.clone()).collect(),
        Path::new(&source_args[5]),
        Path::new(&source_args[6]),
    );
}

#[allow(clippy::too_many_arguments)]
fn successor_activation_cases(
    f: &Fixture,
    permit: &pqc_service::integrity::inspection::transformation::preparation::successor_configuration::authorization::Permit,
    next: &Arc<Identity>,
    next_receiver: &Arc<Identity>,
    readiness: Vec<pqc_service::integrity::inspection::transformation::preparation::successor_configuration::readiness::Ready>,
    verification: &Path,
    recipient: &Path,
) {
    use pqc_service::integrity::inspection::transformation::{
        preparation::successor_configuration::activation::{
            Approval, Commit, Draft, ReadinessFiles, ReceiptPin,
        },
        Kind,
    };
    let source = readiness
        .iter()
        .find(|r| r.selection.content.component.kind == Kind::Service)
        .unwrap();
    let component = source.selection.content.component.clone();
    let sha = permit.fingerprint().unwrap();
    let root = tempfile::tempdir().unwrap();
    let text = |p: &Path| p.to_str().unwrap().to_owned();
    let before = hashes(f.root.path());
    let mut incomplete = readiness.clone();
    incomplete.pop();
    assert!(Draft::create(
        permit.clone(),
        &sha,
        next.verifier(),
        &component,
        next.audit_recipient().id(),
        incomplete,
        3600
    )
    .is_err());
    let mut duplicate = readiness.clone();
    duplicate[1] = duplicate[0].clone();
    assert!(Draft::create(
        permit.clone(),
        &sha,
        next.verifier(),
        &component,
        next.audit_recipient().id(),
        duplicate,
        3600
    )
    .is_err());
    assert!(Draft::create(
        permit.clone(),
        &"f".repeat(96),
        next.verifier(),
        &component,
        next.audit_recipient().id(),
        readiness.clone(),
        3600
    )
    .is_err());
    assert!(Draft::create(
        permit.clone(),
        &sha,
        f.source.verifier(),
        &component,
        next.audit_recipient().id(),
        readiness.clone(),
        3600
    )
    .is_err());
    let mut pins = Vec::new();
    for (i, ready) in readiness.iter().enumerate() {
        let file = root.path().join(format!("ready-{i}.json"));
        write_private_bytes(&file, &serde_json::to_vec(ready).unwrap());
        pins.push(ReceiptPin {
            file,
            sha384: ready.fingerprint().unwrap(),
        });
    }
    let inputs = ReadinessFiles {
        version: 1,
        receipts: pins,
    };
    assert_eq!(inputs.read().unwrap().len(), readiness.len());
    let mut wrong_input = inputs.clone();
    wrong_input.receipts[0].sha384 = "f".repeat(96);
    assert!(wrong_input.read().is_err());
    let mut duplicate_input = inputs.clone();
    duplicate_input
        .receipts
        .push(duplicate_input.receipts[0].clone());
    assert!(duplicate_input.read().is_err());
    let request = root.path().join("readiness-input.json");
    write_private_bytes(&request, &serde_json::to_vec(&inputs).unwrap());
    let permit_file = root.path().join("configuration-permit.json");
    write_private_bytes(&permit_file, &serde_json::to_vec(permit).unwrap());
    let draft_file = root.path().join("activation-draft.json");
    let planned = quiescence_command(&[
        "machine-rollover-successor-activation-plan".into(),
        text(&permit_file),
        sha.clone(),
        text(&request),
        text(verification),
        text(recipient),
        "service".into(),
        component.scope.clone(),
        component.node_id.to_string(),
        "3600".into(),
        text(&draft_file),
    ]);
    let draft = Draft::load(&draft_file).unwrap();
    let draft_sha = draft.fingerprint().unwrap();
    assert_eq!(planned["draft_sha384"], draft_sha);
    assert_eq!(planned["activated"], false);
    assert!(draft.publish(&draft_file).is_err());
    assert!(draft
        .publish(
            &f.database
                .parent()
                .unwrap()
                .join("forbidden-activation.json")
        )
        .is_err());
    assert!(Approval::issue(&draft, &f.source).is_err());
    let mut approvals = Vec::new();
    let mut approval_files = Vec::new();
    for name in ["source", "receiver"] {
        let file = root.path().join(format!("{name}-approval.json"));
        let signer = f
            .root
            .path()
            .join(format!("q-{name}-candidate-config.json"));
        let approved = quiescence_command(&[
            "machine-rollover-successor-activation-approve".into(),
            text(&draft_file),
            draft_sha.clone(),
            text(&signer),
            text(&file),
        ]);
        assert_eq!(approved["activated"], false);
        approvals.push(Approval::load(&file).unwrap());
        approval_files.push(file);
    }
    assert!(Commit::collect(draft.clone(), &draft_sha, vec![approvals[0].clone()]).is_err());
    assert!(Commit::collect(
        draft.clone(),
        &draft_sha,
        vec![approvals[0].clone(), approvals[0].clone()]
    )
    .is_err());
    let mut other = draft.clone();
    other.nonce = if draft.nonce == "a".repeat(32) {
        "b".repeat(32)
    } else {
        "a".repeat(32)
    };
    let other_approval = Approval::issue(&other, next_receiver).unwrap();
    assert!(Commit::collect(
        draft.clone(),
        &draft_sha,
        vec![approvals[0].clone(), other_approval]
    )
    .is_err());
    let mut wrong_domain = approvals.clone();
    let source_approval = wrong_domain
        .iter_mut()
        .find(|a| a.scope == component.scope && a.node_id == component.node_id)
        .unwrap();
    source_approval.proof = source.proof.clone();
    assert!(Commit::collect(draft.clone(), &draft_sha, wrong_domain).is_err());
    let commit_file = root.path().join("activation-commit.json");
    write_private_bytes(&commit_file, b"preserve conflicting activation output");
    assert!(Commit::finish(draft.clone(), &draft_sha, approvals.clone(), &commit_file).is_err());
    assert_eq!(
        fs::read(&commit_file).unwrap(),
        b"preserve conflicting activation output"
    );
    fs::remove_file(&commit_file).unwrap(); // Disposable fixture only.
    #[cfg(feature = "test-faults")]
    {
        use pqc_service::integrity::inspection::transformation::preparation::successor_configuration::activation::InterruptionPoint;
        let mut retained = None;
        for point in [
            InterruptionPoint::FileDurable,
            InterruptionPoint::DirectoryDurable,
        ] {
            assert_eq!(
                Commit::finish_with_interruption(
                    draft.clone(),
                    &draft_sha,
                    approvals.clone(),
                    &commit_file,
                    point
                )
                .err(),
                Some("injected activation publication interruption; preserve evidence")
            );
            let bytes = fs::read(&commit_file).unwrap();
            if let Some(previous) = &retained {
                assert_eq!(previous, &bytes);
            } else {
                retained = Some(bytes);
            }
        }
    }
    let mut finish_args = vec![
        "machine-rollover-successor-activation-finish".into(),
        text(&draft_file),
        draft_sha.clone(),
        text(&commit_file),
    ];
    finish_args.extend(approval_files.iter().map(|p| text(p)));
    let completed = quiescence_command(&finish_args);
    let commit = Commit::load(&commit_file).unwrap();
    let commit_sha = commit.fingerprint().unwrap();
    assert_eq!(completed["commit_sha384"], commit_sha);
    assert_eq!(completed["activation_authorized"], true);
    assert_eq!(completed["activated"], false);
    let saved = fs::read(&commit_file).unwrap();
    quiescence_command(&finish_args);
    assert_eq!(saved, fs::read(&commit_file).unwrap());
    let checked = commit
        .check_public(
            &commit_sha,
            next.verifier(),
            &component,
            next.audit_recipient().id(),
        )
        .unwrap();
    assert_eq!(checked.readiness_receipts_verified, readiness.len());
    assert_eq!(checked.successor_approvals_verified, 2);
    assert!(
        checked.activation_authorized
            && !checked.activated
            && !checked.current_custody_verified
            && !checked.private_files_opened
    );
    assert!(commit
        .check_public(
            &"f".repeat(96),
            next.verifier(),
            &component,
            next.audit_recipient().id()
        )
        .is_err());
    assert!(commit
        .check_public(
            &commit_sha,
            f.source.verifier(),
            &component,
            next.audit_recipient().id()
        )
        .is_err());
    assert!(commit
        .check_public(&commit_sha, next.verifier(), &component, &"f".repeat(96))
        .is_err());
    let mut modified = commit.clone();
    modified.draft.readiness.pop();
    assert!(modified
        .check_public(
            &modified.fingerprint().unwrap(),
            next.verifier(),
            &component,
            next.audit_recipient().id()
        )
        .is_err());
    assert_eq!(hashes(f.root.path()), before);
    let hidden = f
        .root
        .path()
        .with_extension("activation-public-unavailable");
    fs::rename(f.root.path(), &hidden).unwrap();
    let public = commit.check_public(
        &commit_sha,
        next.verifier(),
        &component,
        next.audit_recipient().id(),
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
    command.args([
        "machine-rollover-successor-activation-public-check".into(),
        text(&commit_file),
        commit_sha.clone(),
        text(verification),
        text(recipient),
        "service".into(),
        component.scope.clone(),
        component.node_id.to_string(),
    ]);
    if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
        command.arg("--insecure-development");
    }
    let cli_public = command.output();
    fs::rename(hidden, f.root.path()).unwrap();
    assert!(public.unwrap().activation_authorized);
    let output = cli_public.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["activation_authorized"], true);
    assert_eq!(value["current_custody_verified"], false);
    assert_eq!(value["activated"], false);
    assert_eq!(hashes(f.root.path()), before);
    successor_local_delivery_preparation_cases(
        f,
        &commit,
        next,
        next_receiver,
        verification,
        recipient,
    );
}

fn successor_local_delivery_preparation_cases(
    f: &Fixture,
    commit: &pqc_service::integrity::inspection::transformation::preparation::successor_configuration::activation::Commit,
    next: &Arc<Identity>,
    next_receiver: &Arc<Identity>,
    source_verification: &Path,
    source_recipient: &Path,
) {
    use pqc_service::integrity::inspection::transformation::{
        preparation::successor_configuration::activation::{self, delivery::Intent},
        Kind,
    };
    let public = tempfile::tempdir().unwrap();
    let commit_file = public.path().join("commit.json");
    write_private_bytes(&commit_file, &serde_json::to_vec(commit).unwrap());
    let sha = commit.fingerprint().unwrap();
    let text = |p: &Path| p.to_str().unwrap().to_owned();
    let mut public_cases = Vec::new();
    for ready in &commit.draft.readiness {
        let component = &ready.selection.content.component;
        let owner = if component.kind == Kind::Receiver {
            next_receiver
        } else {
            next
        };
        let configuration = &ready.selection.content.configuration_file;
        let root = &ready.selection.content.directory.path;
        let kind = match component.kind {
            Kind::Service => "service",
            Kind::LocalAudit => "local-audit",
            Kind::Receiver => "receiver",
        };
        let (verification, recipient) = if component.kind == Kind::Receiver {
            let candidate: Value = serde_json::from_slice(
                &fs::read(f.root.path().join("q-receiver-candidate-config.json")).unwrap(),
            )
            .unwrap();
            let keys = public.path().join("receiver-trust.json");
            write_private_bytes(
                &keys,
                &fs::read(candidate["trusted_keys_file"].as_str().unwrap()).unwrap(),
            );
            let verification = public.path().join("receiver-verification.json");
            write_private_bytes(
                &verification,
                &serde_json::to_vec(&pqc_service::integrity::VerificationConfig {
                    scope: owner.scope().into(),
                    trusted_keys_file: keys,
                })
                .unwrap(),
            );
            let recipient = public.path().join("receiver-recipient.json");
            write_private_bytes(
                &recipient,
                &owner.audit_recipient().public_document().unwrap(),
            );
            (verification, recipient)
        } else {
            (source_verification.into(), source_recipient.into())
        };
        let mut local_args = vec![
            "machine-rollover-successor-activation-local-status".into(),
            text(&commit_file),
            sha.clone(),
            text(&verification),
            text(&recipient),
            kind.into(),
            component.scope.clone(),
            component.node_id.to_string(),
            text(configuration),
        ];
        let before = hashes(f.root.path());
        let status = quiescence_command(&local_args);
        assert_eq!(status["prepared"], false);
        assert_eq!(status["startup_blocked"], true);
        assert_eq!(status["activated"], false);
        assert!(commit
            .prepare_local_delivery(
                &"f".repeat(96),
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        assert!(commit
            .prepare_local_delivery(
                &sha,
                f.source.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        assert_eq!(hashes(f.root.path()), before);
        let unknown = root.join("successor-activation.unknown.json");
        write_private_bytes(&unknown, b"preserve unknown preparation evidence");
        assert!(commit
            .prepare_local_delivery(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        assert_eq!(
            fs::read(&unknown).unwrap(),
            b"preserve unknown preparation evidence"
        );
        assert!(!root.join("successor-activation.intent.json").exists());
        fs::remove_file(unknown).unwrap(); // Disposable fixture only.
        let lock = fs::File::open(root.join(match component.kind {
            Kind::Service => "store.sqlite.lock",
            Kind::LocalAudit => "denials.lock",
            Kind::Receiver => "archive.audit.lock",
        }))
        .unwrap();
        fs2::FileExt::try_lock_exclusive(&lock).unwrap();
        assert!(commit
            .prepare_local_delivery(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        drop(lock);
        let mut moved = Vec::new();
        for other in &commit.draft.readiness {
            if other.selection.content.component != *component {
                let from = other.selection.content.directory.path.clone();
                let to = from.with_extension("delivery-unavailable");
                fs::rename(&from, &to).unwrap();
                moved.push((from, to));
            }
        }
        let capture = &commit
            .draft
            .permit
            .draft
            .retirement
            .permit
            .draft
            .quiescence
            .permit
            .draft
            .prepared
            .draft
            .permit
            .plan
            .capture
            .plan
            .root;
        let hidden = capture.with_extension("delivery-unavailable");
        fs::rename(capture, &hidden).unwrap();
        moved.push((capture.clone(), hidden));
        #[cfg(feature = "test-faults")]
        {
            use activation::delivery::InterruptionPoint;
            let mut retained = None;
            for point in [
                InterruptionPoint::IntentFile,
                InterruptionPoint::IntentDirectory,
            ] {
                assert_eq!(
                    commit
                        .prepare_local_delivery_with_interruption(
                            &sha,
                            owner.verifier(),
                            component,
                            owner.audit_recipient().id(),
                            configuration,
                            point
                        )
                        .err(),
                    Some("injected local delivery preparation interruption; preserve evidence")
                );
                let bytes = fs::read(root.join("successor-activation.intent.json")).unwrap();
                if let Some(previous) = &retained {
                    assert_eq!(previous, &bytes);
                } else {
                    retained = Some(bytes);
                }
                let status = commit
                    .inspect_local_delivery(
                        &sha,
                        owner.verifier(),
                        component,
                        owner.audit_recipient().id(),
                        configuration,
                    )
                    .unwrap();
                assert!(
                    status.prepared
                        && status.startup_blocked
                        && !status.activated
                        && !status.customer_unseal_performed
                );
            }
        }
        let result = commit.prepare_local_delivery(
            &sha,
            owner.verifier(),
            component,
            owner.audit_recipient().id(),
            configuration,
        );
        for (from, to) in moved.into_iter().rev() {
            fs::rename(to, from).unwrap();
        }
        let prepared = result.unwrap();
        assert!(
            prepared.prepared
                && prepared.startup_blocked
                && !prepared.activated
                && !prepared.customer_unseal_performed
        );
        let intent = Intent::load(&prepared.intent_file).unwrap();
        let intent_sha = intent.fingerprint().unwrap();
        assert_eq!(prepared.preparation_sha384.as_ref(), Some(&intent_sha));
        let all = hashes(f.root.path());
        local_args[0] = "machine-rollover-successor-activation-local-prepare".into();
        let retried = quiescence_command(&local_args);
        assert_eq!(retried["preparation_sha384"], intent_sha);
        assert_eq!(retried["activated"], false);
        assert_eq!(hashes(f.root.path()), all);
        for (path, hash) in &before {
            assert_eq!(
                all.get(path),
                Some(hash),
                "unexpected preparation write: {}",
                path.display()
            );
        }
        let checked = intent
            .check_public(
                &intent_sha,
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
            )
            .unwrap();
        assert!(
            checked.candidate_authorized
                && !checked.startup_permitted
                && !checked.activated
                && !checked.current_custody_verified
                && !checked.private_files_opened
        );
        let saved = fs::read(&prepared.intent_file).unwrap();
        write_private_bytes(&prepared.intent_file, b"conflicting local proposal");
        assert!(commit
            .prepare_local_delivery(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        assert_eq!(
            fs::read(&prepared.intent_file).unwrap(),
            b"conflicting local proposal"
        );
        write_private_bytes(&prepared.intent_file, &saved); // Disposable fixture only.
        let public_intent = public.path().join(format!("{kind}-intent.json"));
        write_private_bytes(&public_intent, &saved);
        let args = vec![
            "machine-rollover-successor-activation-local-public-check".into(),
            text(&public_intent),
            intent_sha,
            sha.clone(),
            text(&verification),
            text(&recipient),
            kind.into(),
            component.scope.clone(),
            component.node_id.to_string(),
        ];
        let verified = quiescence_command(&args);
        assert_eq!(verified["candidate_authorized"], true);
        assert_eq!(verified["startup_permitted"], false);
        public_cases.push((intent, owner, args));
    }
    // A separately approved global proposal still cannot replace a locally retained selection.
    let mut other = commit.draft.clone();
    other.nonce = if other.nonce == "e".repeat(32) {
        "f".repeat(32)
    } else {
        "e".repeat(32)
    };
    let approvals = vec![
        activation::Approval::issue(&other, next).unwrap(),
        activation::Approval::issue(&other, next_receiver).unwrap(),
    ];
    let other =
        activation::Commit::collect(other.clone(), &other.fingerprint().unwrap(), approvals)
            .unwrap();
    let source = commit
        .draft
        .readiness
        .iter()
        .find(|r| r.selection.content.component.kind == Kind::Service)
        .unwrap();
    let unchanged = hashes(f.root.path());
    assert!(other
        .prepare_local_delivery(
            &other.fingerprint().unwrap(),
            next.verifier(),
            &source.selection.content.component,
            next.audit_recipient().id(),
            &source.selection.content.configuration_file
        )
        .is_err());
    assert_eq!(hashes(f.root.path()), unchanged);
    let hidden = f.root.path().with_extension("delivery-public-unavailable");
    fs::rename(f.root.path(), &hidden).unwrap();
    let results: Vec<_> = public_cases
        .iter()
        .map(|(intent, owner, _)| {
            intent.check_public(
                &intent.fingerprint().unwrap(),
                &sha,
                owner.verifier(),
                &intent.component,
                owner.audit_recipient().id(),
            )
        })
        .collect();
    let cli: Vec<_> = public_cases
        .iter()
        .map(|(_, _, args)| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
            command.args(args);
            if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
                command.arg("--insecure-development");
            }
            command.output()
        })
        .collect();
    fs::rename(hidden, f.root.path()).unwrap();
    for result in results {
        assert!(!result.unwrap().startup_permitted);
    }
    for result in cli {
        let output = result.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["candidate_authorized"], true);
        assert_eq!(value["startup_permitted"], false);
        assert_eq!(value["private_files_opened"], false);
    }
    successor_cutover_cases(
        f,
        commit,
        next,
        next_receiver,
        source_verification,
        source_recipient,
    );
}

fn successor_cutover_cases(
    f: &Fixture,
    commit: &pqc_service::integrity::inspection::transformation::preparation::successor_configuration::activation::Commit,
    next: &Arc<Identity>,
    next_receiver: &Arc<Identity>,
    source_verification: &Path,
    source_recipient: &Path,
) {
    use pqc_service::integrity::inspection::transformation::{
        preparation::successor_configuration::activation::delivery::{
            completion::{Complete, InterruptionPoint},
            Intent,
        },
        Kind,
    };
    let public = tempfile::tempdir().unwrap();
    let text = |p: &Path| p.to_str().unwrap().to_owned();
    let commit_file = public.path().join("commit.json");
    write_private_bytes(&commit_file, &serde_json::to_vec(commit).unwrap());
    let sha = commit.fingerprint().unwrap();
    let service_config: Value = serde_json::from_slice(
        &fs::read(&commit.draft.permit.draft.proposed.services[0].file).unwrap(),
    )
    .unwrap();
    let local: pqc_service::local_audit::Descriptor = serde_json::from_slice(
        &fs::read(service_config["local_audit_file"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let receiver_config: Value = serde_json::from_slice(
        &fs::read(&commit.draft.permit.draft.proposed.receivers[0].file).unwrap(),
    )
    .unwrap();
    let publisher: Value = serde_json::from_slice(
        &fs::read(service_config["audit_delivery_file"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let archive_id = publisher["receiver_database_id"].as_str().unwrap();
    let source_root = &commit
        .draft
        .readiness
        .iter()
        .find(|r| r.selection.content.component.kind == Kind::Service)
        .unwrap()
        .selection
        .content
        .directory
        .path;
    let receiver_root = &commit
        .draft
        .readiness
        .iter()
        .find(|r| r.selection.content.component.kind == Kind::Receiver)
        .unwrap()
        .selection
        .content
        .directory
        .path;
    let opens = |kind: Kind| -> bool {
        match kind {
            Kind::Service => Store::sealed_with_cipher(
                &source_root.join("store.sqlite"),
                &f.registry,
                f.cipher,
                next.clone(),
            )
            .is_ok(),
            Kind::LocalAudit => LocalOutbox::open(
                &local,
                next.clone(),
                f.cipher,
                Some((next_receiver.verifier(), archive_id)),
            )
            .is_ok(),
            Kind::Receiver => Receiver::open_with_retention(
                &receiver_root.join("archive.sqlite"),
                next_receiver.clone(),
                next.verifier().clone(),
                serde_json::from_value(receiver_config["limits"].clone()).unwrap(),
                serde_json::from_value(receiver_config["retention"].clone()).unwrap(),
            )
            .is_ok(),
        }
    };
    let mut completed = Vec::new();
    for ready in &commit.draft.readiness {
        let component = &ready.selection.content.component;
        let owner = if component.kind == Kind::Receiver {
            next_receiver
        } else {
            next
        };
        let root = &ready.selection.content.directory.path;
        let configuration = &ready.selection.content.configuration_file;
        let intent = Intent::load(&root.join("successor-activation.intent.json")).unwrap();
        let preparation = intent.fingerprint().unwrap();
        let kind = match component.kind {
            Kind::Service => "service",
            Kind::LocalAudit => "local-audit",
            Kind::Receiver => "receiver",
        };
        let (verification, recipient) = if component.kind == Kind::Receiver {
            let candidate: Value = serde_json::from_slice(
                &fs::read(f.root.path().join("q-receiver-candidate-config.json")).unwrap(),
            )
            .unwrap();
            let keys = public.path().join("receiver-trust.json");
            write_private_bytes(
                &keys,
                &fs::read(candidate["trusted_keys_file"].as_str().unwrap()).unwrap(),
            );
            let verification = public.path().join("receiver-verification.json");
            write_private_bytes(
                &verification,
                &serde_json::to_vec(&pqc_service::integrity::VerificationConfig {
                    scope: owner.scope().into(),
                    trusted_keys_file: keys,
                })
                .unwrap(),
            );
            let recipient = public.path().join("receiver-recipient.json");
            write_private_bytes(
                &recipient,
                &owner.audit_recipient().public_document().unwrap(),
            );
            (verification, recipient)
        } else {
            (source_verification.into(), source_recipient.into())
        };
        assert!(!opens(component.kind));
        let before = hashes(f.root.path());
        assert!(commit
            .complete_local_delivery(
                &sha,
                &"f".repeat(96),
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        assert_eq!(hashes(f.root.path()), before);
        let blocked = fs::File::open(root.join(match component.kind {
            Kind::Service => "store.sqlite.lock",
            Kind::LocalAudit => "denials.lock",
            Kind::Receiver => "archive.audit.lock",
        }))
        .unwrap();
        fs2::FileExt::try_lock_exclusive(&blocked).unwrap();
        assert!(commit
            .complete_local_delivery(
                &sha,
                &preparation,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                configuration
            )
            .is_err());
        drop(blocked);
        assert_eq!(hashes(f.root.path()), before);
        let mut moved = Vec::new();
        for other in &commit.draft.readiness {
            if other.selection.content.component != *component {
                let from = other.selection.content.directory.path.clone();
                let to = from.with_extension("cutover-unavailable");
                fs::rename(&from, &to).unwrap();
                moved.push((from, to));
            }
        }
        let capture = &commit
            .draft
            .permit
            .draft
            .retirement
            .permit
            .draft
            .quiescence
            .permit
            .draft
            .prepared
            .draft
            .permit
            .plan
            .capture
            .plan
            .root;
        let hidden = capture.with_extension("cutover-unavailable");
        fs::rename(capture, &hidden).unwrap();
        moved.push((capture.clone(), hidden));
        #[cfg(feature = "test-faults")]
        for point in [
            InterruptionPoint::Blocker,
            InterruptionPoint::MarkerRenamed,
            InterruptionPoint::MarkerDurable,
            InterruptionPoint::GuardTemporary,
            InterruptionPoint::GuardRenamed,
            InterruptionPoint::GuardDurable,
            InterruptionPoint::CompleteFile,
            InterruptionPoint::CompleteDirectory,
            InterruptionPoint::BlockerRetired,
        ] {
            assert_eq!(
                commit
                    .complete_local_delivery_with_interruption(
                        &sha,
                        &preparation,
                        owner.verifier(),
                        component,
                        owner.audit_recipient().id(),
                        configuration,
                        point
                    )
                    .err(),
                Some("injected successor cutover interruption; preserve evidence"),
                "{kind} {point:?}"
            );
            let status = commit
                .inspect_local_activation(
                    &sha,
                    &preparation,
                    owner.verifier(),
                    component,
                    owner.audit_recipient().id(),
                    configuration,
                )
                .unwrap();
            assert_eq!(
                status.admission_installed,
                point == InterruptionPoint::BlockerRetired
            );
            assert_eq!(
                status.startup_blocked,
                point != InterruptionPoint::BlockerRetired
            );
            assert_eq!(
                opens(component.kind),
                point == InterruptionPoint::BlockerRetired
            );
        }
        let result = commit.complete_local_delivery(
            &sha,
            &preparation,
            owner.verifier(),
            component,
            owner.audit_recipient().id(),
            configuration,
        );
        for (from, to) in moved.into_iter().rev() {
            fs::rename(to, from).unwrap();
        }
        let result = result.unwrap();
        assert!(
            result.admission_installed
                && !result.runtime_started
                && !result.customer_unseal_performed
        );
        assert!(opens(component.kind));
        assert!(!root.join(".keyloom-staging").exists());
        assert!(root.join("successor-activation.staging.retired").exists());
        let complete = Complete::load(&root.join("successor-activation.complete.json")).unwrap();
        assert_eq!(result.completion_sha384, complete.fingerprint().unwrap());
        let mut args = vec![
            "machine-rollover-successor-activation-local-active-status".into(),
            text(&commit_file),
            sha.clone(),
            preparation.clone(),
            text(&verification),
            text(&recipient),
            kind.into(),
            component.scope.clone(),
            component.node_id.to_string(),
            text(configuration),
        ];
        let status = quiescence_command(&args);
        assert_eq!(status["admission_installed"], true);
        args[0] = "machine-rollover-successor-activation-local-complete".into();
        let stable = hashes(f.root.path());
        let retried = quiescence_command(&args);
        assert_eq!(retried["completion_sha384"], result.completion_sha384);
        assert_eq!(hashes(f.root.path()), stable);
        let public_intent = public.path().join(format!("{kind}-intent.json"));
        let public_complete = public.path().join(format!("{kind}-complete.json"));
        write_private_bytes(&public_intent, &serde_json::to_vec(&intent).unwrap());
        write_private_bytes(&public_complete, &serde_json::to_vec(&complete).unwrap());
        let checked = complete
            .check_public(
                &complete.fingerprint().unwrap(),
                &intent,
                &preparation,
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
            )
            .unwrap();
        assert_eq!(checked["local_completion_attested"], true);
        assert_eq!(checked["current_custody_verified"], false);
        let public_args = vec![
            "machine-rollover-successor-activation-completion-public-check".into(),
            text(&public_complete),
            complete.fingerprint().unwrap(),
            text(&public_intent),
            preparation.clone(),
            sha.clone(),
            text(&verification),
            text(&recipient),
            kind.into(),
            component.scope.clone(),
            component.node_id.to_string(),
        ];
        quiescence_command(&public_args);
        completed.push((ready.clone(), intent, complete, public_args));
    }
    // Cold admission does not reconstruct customer keys. The preserved disabled
    // customer key becomes readable only after an explicit known-key unseal.
    let store = Store::sealed_with_cipher(
        &source_root.join("store.sqlite"),
        &f.registry,
        f.cipher,
        next.clone(),
    )
    .unwrap();
    assert!(!store.is_available());
    assert!(store.load("tenant", &"e".repeat(32)).is_err());
    drop(store);
    let store = Store::open_with_cipher(
        &source_root.join("store.sqlite"),
        zeroize::Zeroizing::new([91; 32]),
        &f.registry,
        f.cipher,
        next.clone(),
    )
    .unwrap();
    let record = store.load("tenant", &"e".repeat(32)).unwrap();
    assert!(record.disabled);
    assert!(!record.secret.is_empty());
    let profile = f.registry.get("document-signing", 2).unwrap().clone();
    let (public_key, secret) = pqc_service::crypto::generate(&profile.algorithm).unwrap();
    store
        .insert(
            pqc_service::store::KeyMetadata {
                id: "f".repeat(32),
                tenant: "tenant".into(),
                profile,
                public_key,
                created_at: pqc_service::identity::now(),
                replaces: None,
            },
            &secret,
        )
        .unwrap();
    store
        .audit(&json!({"operation":"test-post-cutover-customer-operation"}))
        .unwrap();
    let mut receiver = Receiver::open_with_retention(
        &receiver_root.join("archive.sqlite"),
        next_receiver.clone(),
        next.verifier().clone(),
        serde_json::from_value(receiver_config["limits"].clone()).unwrap(),
        serde_json::from_value(receiver_config["retention"].clone()).unwrap(),
    )
    .unwrap();
    while let Some((cursor, request)) = store
        .pending_audit_delivery(next_receiver.verifier(), archive_id)
        .unwrap()
    {
        let ack = receiver.receive(&request).unwrap();
        store
            .acknowledge_audit_delivery(next_receiver.verifier(), &cursor, &request, &ack)
            .unwrap();
    }
    let mut local_outbox = LocalOutbox::open(
        &local,
        next.clone(),
        f.cipher,
        Some((next_receiver.verifier(), archive_id)),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    local_outbox
        .ingest(&pqc_service::denial_audit::Batch {
            version: 1,
            batch_id: "c".repeat(32),
            observed_from: now,
            observed_until: now,
            counts: vec![pqc_service::denial_audit::Count {
                plane: pqc_service::denial_audit::Plane::Operator,
                kind: pqc_service::denial_audit::Kind::Authorization,
                count: 1,
            }],
            counter_saturated: false,
        })
        .unwrap();
    local_outbox.freeze().unwrap();
    while let Some((cursor, request)) = local_outbox.pending().unwrap() {
        let ack = receiver.receive(&request).unwrap();
        local_outbox
            .acknowledge(next_receiver.verifier(), &cursor, &request, &ack)
            .unwrap();
    }
    receiver.statistics().unwrap();
    // A completed retry works while all runtime locks are held and old private
    // credential references are unavailable. No initial mutable image is read.
    let keys = f.root.path().join("local-credentials");
    let hidden_keys = f.root.path().join("cutover-retained-credentials");
    fs::rename(&keys, &hidden_keys).unwrap();
    let mut retry_results = Vec::new();
    for (ready, intent, complete, _) in &completed {
        let component = &ready.selection.content.component;
        let owner = if component.kind == Kind::Receiver {
            next_receiver
        } else {
            next
        };
        retry_results.push(commit.complete_local_delivery(
            &sha,
            &intent.fingerprint().unwrap(),
            owner.verifier(),
            component,
            owner.audit_recipient().id(),
            &ready.selection.content.configuration_file,
        ));
        let ready_retry = commit
            .draft
            .permit
            .prepare_local_successor(
                &commit.draft.permit.fingerprint().unwrap(),
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                &ready.selection.content.configuration_file,
            )
            .unwrap();
        assert_eq!(
            ready_retry.fingerprint().unwrap(),
            ready.fingerprint().unwrap()
        );
        let status = commit
            .inspect_local_activation(
                &sha,
                &intent.fingerprint().unwrap(),
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                &ready.selection.content.configuration_file,
            )
            .unwrap();
        assert!(
            status.admission_installed
                && !status.initial_payloads_verified
                && !status.private_credentials_verified
        );
        assert_eq!(
            status.completion_sha384,
            Some(complete.fingerprint().unwrap())
        );
    }
    fs::rename(&hidden_keys, &keys).unwrap();
    for result in retry_results {
        assert!(result.unwrap().admission_installed);
    }
    drop(local_outbox);
    drop(receiver);
    drop(store);
    let restarted = Store::sealed_with_cipher(
        &source_root.join("store.sqlite"),
        &f.registry,
        f.cipher,
        next.clone(),
    )
    .unwrap();
    assert!(!restarted.is_available());
    drop(restarted);
    // A later ceremony must be able to inspect the completed source, then
    // reconstruct that same inventory from approved captures without reopening
    // original roots, configurations or private credentials.
    use pqc_service::integrity::{
        inspection::{staging, witness},
        rollover::ApprovalRole,
    };
    let mut installed = commit.draft.permit.draft.proposed.clone();
    let boundaries = installed.inspect().unwrap().inspection.boundaries;
    let mut following = Vec::new();
    for (index, current) in [next, next_receiver].into_iter().enumerate() {
        let scope = installed
            .scopes
            .iter_mut()
            .find(|scope| {
                Bundle::load(&scope.bundle_file, &scope.original_anchor_sha384)
                    .unwrap()
                    .verify(&scope.original_anchor_sha384)
                    .unwrap()
                    .scope()
                    == current.scope()
            })
            .unwrap();
        let bundle = Bundle::load(&scope.bundle_file, &scope.original_anchor_sha384).unwrap();
        let epoch = bundle.transitions.len() as u64 + 1;
        let provision =
            pqc_service::integrity::generate(current.scope(), current.node_id()).unwrap();
        let mut public = bundle
            .verify(&scope.original_anchor_sha384)
            .unwrap()
            .public_document()
            .unwrap();
        for key in public.keys.iter_mut().filter(|key| key.active) {
            key.active = false;
            for purpose in pqc_service::integrity::rollover::PURPOSES {
                let through = boundaries
                    .iter()
                    .filter(|b| {
                        b.scope == current.scope() && b.key_id == key.key_id && b.purpose == purpose
                    })
                    .map(|b| b.through)
                    .max()
                    .unwrap_or(0)
                    .max(
                        if purpose == pqc_service::integrity::Purpose::TrustTransition {
                            epoch
                        } else {
                            0
                        },
                    );
                let from = key.bounds.get(&purpose).map_or(0, |range| range.from);
                key.bounds.insert(
                    purpose,
                    pqc_service::integrity::VersionRange {
                        from,
                        through: Some(through),
                    },
                );
            }
        }
        public.keys.push(provision.public.clone());
        let trust_file = f.root.path().join(format!("cycle-two-{index}-trust.json"));
        write(&trust_file, &serde_json::to_value(&public).unwrap());
        let secret_file = f
            .root
            .path()
            .join(format!("cycle-two-{index}-private.json"));
        write_private_bytes(&secret_file, provision.secret_document());
        let config = pqc_service::integrity::Config {
            scope: current.scope().into(),
            node_id: current.node_id(),
            trusted_keys_file: trust_file,
            secret_key_file: secret_file,
            audit_recipient_file: if index == 0 {
                f.source_config.audit_recipient_file.clone()
            } else {
                f.receiver_config.audit_recipient_file.clone()
            },
        };
        let following_owner = Arc::new(Identity::load(&config).unwrap());
        let mut transition = bundle
            .prepare(&scope.original_anchor_sha384, public)
            .unwrap();
        transition.previous_approvals.push(
            bundle
                .endorse(
                    &scope.original_anchor_sha384,
                    &transition,
                    current,
                    ApprovalRole::PreviousApproval,
                )
                .unwrap(),
        );
        transition.successor_possessions.push(
            bundle
                .endorse(
                    &scope.original_anchor_sha384,
                    &transition,
                    &following_owner,
                    ApprovalRole::SuccessorPossession,
                )
                .unwrap(),
        );
        let successor = bundle
            .append(&scope.original_anchor_sha384, transition)
            .unwrap();
        let file = f.root.path().join(format!("cycle-two-{index}-bundle.json"));
        write_private_bytes(
            &file,
            &successor.encode(&scope.original_anchor_sha384).unwrap(),
        );
        scope.successor_bundle_file = Some(file);
        following.push(following_owner);
    }
    let intent = witness::Intent::create(&installed, 900).unwrap();
    let mut receipts = Vec::new();
    for owner in [next, next_receiver] {
        receipts.push(
            witness::Receipt::issue(&installed, &intent, owner, ApprovalRole::PreviousApproval)
                .unwrap(),
        );
    }
    for owner in &following {
        receipts.push(
            witness::Receipt::issue(
                &installed,
                &intent,
                owner,
                ApprovalRole::SuccessorPossession,
            )
            .unwrap(),
        );
    }
    let witnesses = witness::WitnessSet::collect(&installed, intent, receipts).unwrap();
    let capture_parent = tempfile::tempdir().unwrap();
    let captured = capture_parent.path().join("activated-capture");
    let plan = staging::Plan::create(&installed, witnesses, &captured).unwrap();
    let mut approvals = Vec::new();
    for owner in [next, next_receiver] {
        approvals.push(
            staging::Approval::issue(&installed, &plan, owner, ApprovalRole::PreviousApproval)
                .unwrap(),
        );
    }
    for owner in &following {
        approvals.push(
            staging::Approval::issue(&installed, &plan, owner, ApprovalRole::SuccessorPossession)
                .unwrap(),
        );
    }
    let permit = staging::Permit::collect(&installed, plan, approvals).unwrap();
    permit.copy_quarantined(&installed).unwrap();
    let unavailable = f.root.path().with_extension("activated-source-unavailable");
    fs::rename(f.root.path(), &unavailable).unwrap();
    let result = staging::inventory(&installed, &captured, &permit.fingerprint().unwrap());
    fs::rename(&unavailable, f.root.path()).unwrap();
    let report = result.unwrap();
    assert_eq!(report.inventory.inspection.artifacts, 3);
    assert!(!report.source_freshness_verified && !report.source_fenced && !report.activated);
    let completion_blob = permit
        .plan
        .objects
        .iter()
        .find(|object| {
            object.source.file_name().and_then(|n| n.to_str())
                == Some("successor-activation.complete.json")
        })
        .unwrap();
    assert!(
        completion_blob.source.is_file(),
        "original evidence was not restored"
    );
    let blob = captured.join(&completion_blob.name);
    let bytes = fs::read(&blob).unwrap();
    fs::remove_file(&blob).unwrap();
    assert!(
        staging::inventory(&installed, &captured, &permit.fingerprint().unwrap()).is_err(),
        "missing capture fell back to available original completion"
    );
    write_private_bytes(&blob, &bytes);
    assert!(staging::inventory(&installed, &captured, &permit.fingerprint().unwrap()).is_ok());
    second_successor_rollover(
        f,
        &installed,
        &captured,
        &permit,
        next,
        next_receiver,
        &following
            .iter()
            .cloned()
            .zip([
                f.root.path().join("cycle-two-0-private.json"),
                f.root.path().join("cycle-two-1-private.json"),
            ])
            .collect::<Vec<_>>(),
    );
    let hidden = f.root.path().with_extension("cutover-public-unavailable");
    fs::rename(f.root.path(), &hidden).unwrap();
    let outputs: Vec<_> = completed
        .iter()
        .map(|(_, _, _, args)| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
            command.args(args);
            if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
                command.arg("--insecure-development");
            }
            command.output()
        })
        .collect();
    fs::rename(hidden, f.root.path()).unwrap();
    for output in outputs {
        let output = output.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["local_completion_attested"], true);
        assert_eq!(value["private_files_opened"], false);
    }
}

fn second_successor_rollover(
    f: &Fixture,
    installed: &Installation,
    captured: &Path,
    capture: &pqc_service::integrity::inspection::staging::Permit,
    current: &Arc<Identity>,
    current_receiver: &Arc<Identity>,
    successor_owners: &[(Arc<Identity>, PathBuf)],
) {
    use pqc_service::integrity::{
        inspection::transformation::{
            self as tx,
            preparation::{
                quiescence::{self as q, retirement as r},
                successor_configuration::{
                    activation, authorization,
                    generation::{Credentials, Request},
                },
            },
        },
        rollover::ApprovalRole,
    };
    let following = successor_owners
        .iter()
        .map(|(owner, _)| owner.clone())
        .collect::<Vec<_>>();
    let signing_key_files = successor_owners
        .iter()
        .map(|(_, file)| file.clone())
        .collect::<Vec<_>>();
    eprintln!("second rollover starting: {:?}", f.cipher);
    let original_service: Value =
        serde_json::from_slice(&fs::read(&installed.services[0].file).unwrap()).unwrap();
    let original_store = Store::open_with_cipher(
        Path::new(original_service["database"].as_str().unwrap()),
        zeroize::Zeroizing::new([91; 32]),
        &f.registry,
        f.cipher,
        current.clone(),
    )
    .unwrap();
    let preserved_key = original_store.load("tenant", &"e".repeat(32)).unwrap();
    drop(original_store);

    let signers = [
        (&**current, ApprovalRole::PreviousApproval),
        (&**current_receiver, ApprovalRole::PreviousApproval),
        (&*following[0], ApprovalRole::SuccessorPossession),
        (&*following[1], ApprovalRole::SuccessorPossession),
    ];
    let work = f.root.path().join("second-rollover");
    let prepared = prepare_following(
        installed,
        captured,
        capture,
        [&**current, &**current_receiver],
        &following,
        &work,
    );
    let service: Value =
        serde_json::from_slice(&fs::read(&installed.services[0].file).unwrap()).unwrap();
    let credentials = f.root.path().join("subsequent-credentials");
    fs::create_dir(&credentials).unwrap();
    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o700)).unwrap();
    let publisher_tls = credentials.join("publisher.key");
    let receiver_tls = credentials.join("receiver.key");
    write_private_bytes(
        &publisher_tls,
        &fs::read(fixture("raft-test-node-1.key")).unwrap(),
    );
    write_private_bytes(
        &receiver_tls,
        &fs::read(fixture("raft-test-node-2.key")).unwrap(),
    );
    let runtime = f.root.path().join("rt2");
    fs::create_dir(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let request = Request {
        version: 1,
        credentials: prepared
            .draft
            .evidence
            .components
            .iter()
            .filter(|e| e.component.kind != tx::Kind::LocalAudit)
            .map(|e| {
                let is_service = e.component.kind == tx::Kind::Service;
                Credentials {
                    component: e.component.clone(),
                    signing_key_file: signing_key_files[usize::from(!is_service)].clone(),
                    socket: is_service.then(|| runtime.join("api.sock")),
                    operator_socket: is_service.then(|| runtime.join("op.sock")),
                    raft_private_key_file: None,
                    publisher_private_key_file: is_service.then(|| publisher_tls.clone()),
                    receiver_private_key_file: (!is_service).then(|| receiver_tls.clone()),
                }
            })
            .collect(),
    };
    let generated = prepared
        .generate_successor_configuration(
            installed,
            &prepared.fingerprint().unwrap(),
            &request,
            &work.join("settings"),
        )
        .unwrap();
    let proposed = Installation::load(&generated.installation).unwrap();
    let draft = q::Draft::create(installed, prepared, 900).unwrap();
    let approvals = signers
        .iter()
        .map(|(s, r)| q::Approval::issue(installed, &draft, s, *r).unwrap())
        .collect();
    let quiescence = q::Permit::collect(installed, draft, approvals).unwrap();
    for source in &quiescence.draft.sources {
        let owner = if source.component.kind == tx::Kind::Receiver {
            current_receiver
        } else {
            current
        };
        quiescence
            .apply(installed, &source.component, owner)
            .unwrap();
    }
    let certificate =
        q::Certificate::finish(installed, quiescence, &work.join("quiescence.json")).unwrap();
    let draft = r::Draft::create(installed, certificate, 900).unwrap();
    let approvals = signers
        .iter()
        .map(|(s, r)| r::Approval::issue(installed, &draft, s, *r).unwrap())
        .collect();
    let retirement = r::Permit::collect(installed, draft, approvals).unwrap();
    if let Some(retained) = retirement.draft.files.iter().find(|file| {
        file.path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.contains(".return-") && name.ends_with(".complete.json"))
    }) {
        let original = fs::read(&retained.path).unwrap();
        write_private_bytes(&retained.path, b"changed retained return proof");
        let before = hashes(f.root.path());
        let component = &retirement.draft.quiescence.permit.draft.sources[0].component;
        let owner = if component.kind == tx::Kind::Receiver {
            current_receiver
        } else {
            current
        };
        assert!(retirement.apply(installed, component, owner).is_err());
        assert_eq!(hashes(f.root.path()), before);
        write_private_bytes(&retained.path, &original); // Disposable fixture only.
    }
    for source in &retirement.draft.quiescence.permit.draft.sources {
        let owner = if source.component.kind == tx::Kind::Receiver {
            current_receiver
        } else {
            current
        };
        retirement
            .apply(installed, &source.component, owner)
            .unwrap();
    }
    let retired =
        r::Certificate::finish(installed, retirement, &work.join("retirement.json")).unwrap();
    let draft = authorization::Draft::create(
        installed,
        retired.clone(),
        &retired.fingerprint().unwrap(),
        proposed,
        900,
    )
    .unwrap();
    let approvals = following
        .iter()
        .map(|s| authorization::Approval::issue(&draft, s).unwrap())
        .collect();
    let authorization = authorization::Permit::collect(installed, draft, approvals).unwrap();
    let authorization_sha = authorization.fingerprint().unwrap();
    let mut readiness = Vec::new();
    for entry in &authorization
        .draft
        .retirement
        .permit
        .draft
        .quiescence
        .permit
        .draft
        .prepared
        .draft
        .evidence
        .components
    {
        let component = &entry.component;
        let owner = &following[usize::from(component.kind == tx::Kind::Receiver)];
        let configuration = if component.kind == tx::Kind::Receiver {
            &authorization.draft.proposed.receivers[0].file
        } else {
            &authorization.draft.proposed.services[0].file
        };
        readiness.push(
            authorization
                .prepare_local_successor(
                    &authorization_sha,
                    owner.verifier(),
                    component,
                    owner.audit_recipient().id(),
                    configuration,
                )
                .unwrap(),
        );
    }
    let service_component = readiness
        .iter()
        .find(|r| r.selection.content.component.kind == tx::Kind::Service)
        .unwrap()
        .selection
        .content
        .component
        .clone();
    let draft = activation::Draft::create(
        authorization,
        &authorization_sha,
        following[0].verifier(),
        &service_component,
        following[0].audit_recipient().id(),
        readiness,
        900,
    )
    .unwrap();
    let approvals = following
        .iter()
        .map(|s| activation::Approval::issue(&draft, s).unwrap())
        .collect();
    let commit =
        activation::Commit::collect(draft.clone(), &draft.fingerprint().unwrap(), approvals)
            .unwrap();
    let sha = commit.fingerprint().unwrap();
    for ready in &commit.draft.readiness {
        let component = &ready.selection.content.component;
        let owner = &following[usize::from(component.kind == tx::Kind::Receiver)];
        let config = &ready.selection.content.configuration_file;
        let preparation = commit
            .prepare_local_delivery(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                config,
            )
            .unwrap();
        let intent = activation::delivery::Intent::load(&preparation.intent_file).unwrap();
        let result = commit
            .complete_local_delivery(
                &sha,
                &intent.fingerprint().unwrap(),
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                config,
            )
            .unwrap();
        assert!(
            result.admission_installed
                && !result.customer_unseal_performed
                && !result.runtime_started
        );
    }
    let root = &commit
        .draft
        .readiness
        .iter()
        .find(|r| r.selection.content.component.kind == tx::Kind::Service)
        .unwrap()
        .selection
        .content
        .directory
        .path;
    let database = root.join("store.sqlite");
    let sealed =
        Store::sealed_with_cipher(&database, &f.registry, f.cipher, following[0].clone()).unwrap();
    assert!(!sealed.is_available());
    drop(sealed);
    let store = Store::open_with_cipher(
        &database,
        zeroize::Zeroizing::new([91; 32]),
        &f.registry,
        f.cipher,
        following[0].clone(),
    )
    .unwrap();
    let key = store.load("tenant", &"e".repeat(32)).unwrap();
    assert!(key.disabled && !key.secret.is_empty());
    let signing = store.load("tenant", &"f".repeat(32)).unwrap();
    assert!(!signing.disabled);
    let message = b"second activation preserves customer signing";
    let signature = pqc_service::crypto::sign_for(
        &signing.metadata.profile.algorithm,
        &signing.secret,
        message,
        b"",
    )
    .unwrap();
    assert!(pqc_service::crypto::verify_for(
        &signing.metadata.profile.algorithm,
        &signing.metadata.public_key,
        message,
        &signature,
        b""
    )
    .unwrap());

    assert!(
        key.secret.as_slice() == preserved_key.secret.as_slice(),
        "customer key material changed"
    );
    assert_eq!(
        serde_json::to_value(&key.metadata).unwrap(),
        serde_json::to_value(&preserved_key.metadata).unwrap()
    );

    store
        .audit(&json!({"operation":"test-second-cutover-customer-operation"}))
        .unwrap();
    drop(store);
    let sealed =
        Store::sealed_with_cipher(&database, &f.registry, f.cipher, following[0].clone()).unwrap();
    assert!(!sealed.is_available());
    drop(sealed);
    assert!(Store::sealed_with_cipher(
        Path::new(service["database"].as_str().unwrap()),
        &f.registry,
        f.cipher,
        current.clone()
    )
    .is_err());

    let settings: Value = serde_json::from_slice(
        &fs::read(&commit.draft.permit.draft.proposed.services[0].file).unwrap(),
    )
    .unwrap();
    let publisher: Value = serde_json::from_slice(
        &fs::read(settings["audit_delivery_file"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let archive_id = publisher["receiver_database_id"].as_str().unwrap();
    let receiver_settings: Value = serde_json::from_slice(
        &fs::read(&commit.draft.permit.draft.proposed.receivers[0].file).unwrap(),
    )
    .unwrap();
    let mut archive = Receiver::open_with_retention(
        Path::new(receiver_settings["database"].as_str().unwrap()),
        following[1].clone(),
        following[0].verifier().clone(),
        serde_json::from_value(receiver_settings["limits"].clone()).unwrap(),
        serde_json::from_value(receiver_settings["retention"].clone()).unwrap(),
    )
    .unwrap();
    let store = Store::open_with_cipher(
        &database,
        zeroize::Zeroizing::new([91; 32]),
        &f.registry,
        f.cipher,
        following[0].clone(),
    )
    .unwrap();
    while let Some((cursor, request)) = store
        .pending_audit_delivery(following[1].verifier(), archive_id)
        .unwrap()
    {
        let ack = archive.receive(&request).unwrap();
        store
            .acknowledge_audit_delivery(following[1].verifier(), &cursor, &request, &ack)
            .unwrap();
    }
    let descriptor =
        serde_json::from_slice(&fs::read(settings["local_audit_file"].as_str().unwrap()).unwrap())
            .unwrap();
    let mut local = LocalOutbox::open(
        &descriptor,
        following[0].clone(),
        f.cipher,
        Some((following[1].verifier(), archive_id)),
    )
    .unwrap();
    let now = pqc_service::identity::now();
    local
        .ingest(&pqc_service::denial_audit::Batch {
            version: 1,
            batch_id: "d".repeat(32),
            observed_from: now,
            observed_until: now,
            counts: vec![pqc_service::denial_audit::Count {
                plane: pqc_service::denial_audit::Plane::Operator,
                kind: pqc_service::denial_audit::Kind::Authorization,
                count: 1,
            }],
            counter_saturated: false,
        })
        .unwrap();
    local.freeze().unwrap();
    while let Some((cursor, request)) = local.pending().unwrap() {
        let ack = archive.receive(&request).unwrap();
        local
            .acknowledge(following[1].verifier(), &cursor, &request, &ack)
            .unwrap();
    }
    archive.statistics().unwrap();
    eprintln!("second rollover completed: {:?}", f.cipher);
}

fn returned_capture_cases(
    f: &Fixture,
    current: &Installation,
    expected_returns: usize,
    repeat: Option<&pqc_service::integrity::inspection::transformation::preparation::quiescence::abort::preparation::Commit>,
) {
    use pqc_service::integrity::{
        inspection::{staging, witness},
        rollover::ApprovalRole,
    };
    eprintln!("returned capture starting: {:?}", f.cipher);
    let store = Store::open_with_cipher(
        &f.database,
        zeroize::Zeroizing::new([91; 32]),
        &f.registry,
        f.cipher,
        f.source.clone(),
    )
    .unwrap();
    if expected_returns == 1 {
        let profile = f.registry.get("document-signing", 2).unwrap().clone();
        let (public_key, secret) = pqc_service::crypto::generate(&profile.algorithm).unwrap();
        store
            .insert(
                pqc_service::store::KeyMetadata {
                    id: "f".repeat(32),
                    tenant: "tenant".into(),
                    profile,
                    public_key,
                    created_at: pqc_service::identity::now(),
                    replaces: None,
                },
                &secret,
            )
            .unwrap();
    } else {
        assert!(!store.load("tenant", &"f".repeat(32)).unwrap().disabled);
    }
    drop(store);
    let mut installation = current.clone();
    let boundaries = installation.inspect().unwrap().inspection.boundaries;
    let mut following = Vec::new();
    let mut signing_files = Vec::new();
    for (index, (owner, config)) in [
        (&f.source, &f.source_config),
        (&f.receiver, &f.receiver_config),
    ]
    .into_iter()
    .enumerate()
    {
        let scope = installation
            .scopes
            .iter_mut()
            .find(|s| {
                Bundle::load(&s.bundle_file, &s.original_anchor_sha384)
                    .unwrap()
                    .verify(&s.original_anchor_sha384)
                    .unwrap()
                    .scope()
                    == owner.scope()
            })
            .unwrap();
        let (next, config_file, bundle) = candidate_for(
            f.root.path(),
            scope,
            owner,
            config,
            &format!("returned-{expected_returns}-{index}"),
            &boundaries,
        );
        scope.successor_bundle_file = Some(bundle);
        following.push(next);
        let config: pqc_service::integrity::Config =
            serde_json::from_slice(&fs::read(config_file).unwrap()).unwrap();
        signing_files.push(config.secret_key_file);
    }
    let signers = [
        (&*f.source, ApprovalRole::PreviousApproval),
        (&*f.receiver, ApprovalRole::PreviousApproval),
        (&*following[0], ApprovalRole::SuccessorPossession),
        (&*following[1], ApprovalRole::SuccessorPossession),
    ];
    let intent = witness::Intent::create(&installation, 900).unwrap();
    let receipts = signers
        .iter()
        .map(|(s, r)| witness::Receipt::issue(&installation, &intent, s, *r).unwrap())
        .collect();
    let witnesses = witness::WitnessSet::collect(&installation, intent, receipts).unwrap();
    let capture_parent = tempfile::tempdir().unwrap();
    let captured = capture_parent.path().join("returned-capture");
    let plan = staging::Plan::create(&installation, witnesses, &captured).unwrap();
    let approvals = signers
        .iter()
        .map(|(s, r)| staging::Approval::issue(&installation, &plan, s, *r).unwrap())
        .collect();
    let permit = staging::Permit::collect(&installation, plan, approvals).unwrap();
    permit.copy_quarantined(&installation).unwrap();
    let hidden = f
        .root
        .path()
        .with_extension("returned-originals-unavailable");
    fs::rename(f.root.path(), &hidden).unwrap();
    let result = staging::inventory(&installation, &captured, &permit.fingerprint().unwrap());
    fs::rename(hidden, f.root.path()).unwrap();
    let report = result.unwrap();
    assert_eq!(report.inventory.inspection.artifacts, 3);
    assert!(!report.source_freshness_verified && !report.source_fenced && !report.activated);
    let completions = permit
        .plan
        .objects
        .iter()
        .filter(|o| {
            o.source
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.contains(".return-") && s.ends_with(".complete.json"))
        })
        .collect::<Vec<_>>();
    assert_eq!(completions.len(), 3 * expected_returns);
    for object in completions {
        let blob = captured.join(&object.name);
        let bytes = fs::read(&blob).unwrap();
        fs::remove_file(&blob).unwrap();
        assert!(
            staging::inventory(&installation, &captured, &permit.fingerprint().unwrap()).is_err(),
            "missing returned completion fell back to live originals"
        );
        write_private_bytes(&blob, &bytes);
    }
    assert!(staging::inventory(&installation, &captured, &permit.fingerprint().unwrap()).is_ok());
    eprintln!("returned capture completed: {:?}", f.cipher);
    if let Some(previous) = repeat {
        let next = repeat_local_return(f, &installation, &captured, &permit, &following, previous);
        let mut current = installation.clone();
        for scope in &mut current.scopes {
            scope.successor_bundle_file = None;
        }
        assert_ne!(next.fingerprint().unwrap(), previous.fingerprint().unwrap());
        returned_capture_cases(f, &current, expected_returns + 1, None);
    } else {
        second_successor_rollover(
            f,
            &installation,
            &captured,
            &permit,
            &f.source,
            &f.receiver,
            &following.into_iter().zip(signing_files).collect::<Vec<_>>(),
        );
    }
}

fn prepare_following(
    installed: &Installation,
    captured: &Path,
    capture: &pqc_service::integrity::inspection::staging::Permit,
    current: [&Identity; 2],
    following: &[Arc<Identity>],
    work: &Path,
) -> pqc_service::integrity::inspection::transformation::preparation::Prepared {
    use pqc_service::integrity::{
        inspection::transformation::{self as tx, preparation as prep},
        rollover::ApprovalRole,
    };
    let signers = [
        (current[0], ApprovalRole::PreviousApproval),
        (current[1], ApprovalRole::PreviousApproval),
        (&*following[0], ApprovalRole::SuccessorPossession),
        (&*following[1], ApprovalRole::SuccessorPossession),
    ];
    fs::create_dir(work).unwrap();
    fs::set_permissions(work, fs::Permissions::from_mode(0o700)).unwrap();
    let inventory = pqc_service::integrity::inspection::staging::inventory(
        installed,
        captured,
        &capture.fingerprint().unwrap(),
    )
    .unwrap();
    let outputs = inventory
        .inventory
        .derived_plan
        .artifacts
        .iter()
        .enumerate()
        .map(|(index, artifact)| {
            let (kind, scope, node_id) = match artifact {
                pqc_service::integrity::inspection::Artifact::Service {
                    scope, node_id, ..
                } => (tx::Kind::Service, scope.clone(), *node_id),
                pqc_service::integrity::inspection::Artifact::LocalAudit {
                    scope, node_id, ..
                } => (tx::Kind::LocalAudit, scope.clone(), *node_id),
                pqc_service::integrity::inspection::Artifact::Receiver {
                    receiver_scope,
                    receiver_node,
                    ..
                } => (tx::Kind::Receiver, receiver_scope.clone(), *receiver_node),
            };
            tx::RequestedOutput {
                component: tx::Component {
                    kind,
                    scope,
                    node_id,
                },
                root: work.join(format!("component-{index}")),
            }
        })
        .collect();
    let plan = tx::Plan::create(
        installed,
        captured,
        &capture.fingerprint().unwrap(),
        tx::Outputs {
            version: 1,
            components: outputs,
        },
    )
    .unwrap();
    let approvals = signers
        .iter()
        .map(|(s, r)| tx::Approval::issue(installed, &plan, s, *r).unwrap())
        .collect();
    let permit = tx::Permit::collect(installed, plan, approvals).unwrap();
    for output in &permit.plan.outputs {
        match output.component.kind {
            tx::Kind::Service => permit
                .transform_service(installed, &output.component, &following[0])
                .unwrap(),
            tx::Kind::LocalAudit => permit
                .transform_local(installed, &output.component, &following[0])
                .unwrap(),
            tx::Kind::Receiver => permit
                .transform_receiver(installed, &output.component, &following[1])
                .unwrap(),
        };
    }
    let draft = prep::Draft::create(installed, permit).unwrap();
    let approvals = signers
        .iter()
        .map(|(s, r)| prep::Approval::issue(installed, &draft, s, *r).unwrap())
        .collect();
    prep::Prepared::finish(installed, draft, approvals, &work.join("prepared.json")).unwrap();
    prep::Prepared::load(&work.join("prepared.json")).unwrap()
}

fn repeat_local_return(
    f: &Fixture, installed: &Installation, captured: &Path,
    capture: &pqc_service::integrity::inspection::staging::Permit,
    following: &[Arc<Identity>],
    previous: &pqc_service::integrity::inspection::transformation::preparation::quiescence::abort::preparation::Commit,
) -> pqc_service::integrity::inspection::transformation::preparation::quiescence::abort::preparation::Commit{
    use pqc_service::integrity::{
        inspection::transformation::{
            preparation::quiescence::{self as q, abort},
            Kind,
        },
        rollover::ApprovalRole,
    };
    eprintln!("repeated return starting: {:?}", f.cipher);
    let artifacts = installed.inspect().unwrap().derived_plan.artifacts;
    let signers = [
        (&*f.source, ApprovalRole::PreviousApproval),
        (&*f.receiver, ApprovalRole::PreviousApproval),
        (&*following[0], ApprovalRole::SuccessorPossession),
        (&*following[1], ApprovalRole::SuccessorPossession),
    ];
    let work = f.root.path().join("repeated-return-work");
    let prepared = prepare_following(
        installed,
        captured,
        capture,
        [&*f.source, &*f.receiver],
        following,
        &work,
    );
    let draft = q::Draft::create(installed, prepared, 900).unwrap();
    let approvals = signers
        .iter()
        .map(|(s, r)| q::Approval::issue(installed, &draft, s, *r).unwrap())
        .collect();
    let base = q::Permit::collect(installed, draft, approvals).unwrap();
    for source in &base.draft.sources {
        let owner = if source.component.kind == Kind::Receiver {
            &f.receiver
        } else {
            &f.source
        };
        base.apply(installed, &source.component, owner).unwrap();
    }
    let before = hashes(f.root.path());
    for artifact in &artifacts {
        let owner = if matches!(
            artifact,
            pqc_service::integrity::inspection::Artifact::Receiver { .. }
        ) {
            &f.receiver
        } else {
            &f.source
        };
        assert!(previous
            .complete_local_return(&previous.fingerprint().unwrap(), artifact, owner)
            .is_err());
    }
    assert_eq!(hashes(f.root.path()), before);
    let draft = abort::Draft::create(installed, installed.clone(), base, 900).unwrap();
    assert_eq!(draft.evidence.retained_admissions.len(), 3);
    let approvals = signers
        .iter()
        .map(|(s, r)| abort::Approval::issue(installed, &draft, s, *r).unwrap())
        .collect();
    let permit = abort::Permit::collect(installed, draft, approvals).unwrap();
    for source in &permit.draft.evidence.sources {
        let owner = if source.source.component.kind == Kind::Receiver {
            &f.receiver
        } else {
            &f.source
        };
        permit
            .prepare(installed, &source.source.component, owner)
            .unwrap();
    }
    let commit =
        abort::preparation::Commit::finish(installed, permit, &work.join("commit.json")).unwrap();
    let sha = commit.fingerprint().unwrap();
    for artifact in &artifacts {
        let owner = if matches!(
            artifact,
            pqc_service::integrity::inspection::Artifact::Receiver { .. }
        ) {
            &f.receiver
        } else {
            &f.source
        };
        commit.prepare_local_return(&sha, artifact, owner).unwrap();
        commit
            .prepare_local_archive_plan(&sha, artifact, owner)
            .unwrap();
        commit
            .archive_local_return_metadata(&sha, artifact, owner)
            .unwrap();
        commit.complete_local_return(&sha, artifact, owner).unwrap();
    }
    // Old proof records remain immutable, and their archive directories retain
    // their original custody even after a later return becomes current.
    let guard = f.database.with_extension("admission.json");
    let old_plan: Value = serde_json::from_slice(
        &fs::read(return_proof(
            &guard,
            &previous.fingerprint().unwrap(),
            "plan",
        ))
        .unwrap(),
    )
    .unwrap();
    let old_archive = PathBuf::from(old_plan["directory"].as_str().unwrap());
    let moved = old_archive.with_extension("custody-moved");
    let data_before = fingerprint(&fs::read(&f.database).unwrap());
    fs::rename(&old_archive, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &old_archive).unwrap();
    assert!(
        Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone()).is_err()
    );
    assert_eq!(fingerprint(&fs::read(&f.database).unwrap()), data_before);
    fs::remove_file(&old_archive).unwrap();
    fs::rename(&moved, &old_archive).unwrap();
    let current_complete = return_proof(&guard, &sha, "complete");
    let saved = fs::read(&current_complete).unwrap();
    let old_complete = fs::read(return_proof(
        &guard,
        &previous.fingerprint().unwrap(),
        "complete",
    ))
    .unwrap();
    write_private_bytes(&current_complete, &old_complete);
    assert!(
        Store::sealed_with_cipher(&f.database, &f.registry, f.cipher, f.source.clone()).is_err()
    );
    assert!(fs::read(&current_complete).unwrap() == old_complete);
    assert_eq!(fingerprint(&fs::read(&f.database).unwrap()), data_before);
    write_private_bytes(&current_complete, &saved);
    let store = Store::open_with_cipher(
        &f.database,
        zeroize::Zeroizing::new([91; 32]),
        &f.registry,
        f.cipher,
        f.source.clone(),
    )
    .unwrap();
    assert!(store.load("tenant", &"e".repeat(32)).unwrap().disabled);
    assert!(!store.load("tenant", &"f".repeat(32)).unwrap().disabled);
    store
        .audit(&json!({"operation":"customer_operation_after_repeated_return"}))
        .unwrap();
    drop(store);
    for artifact in &artifacts {
        let owner = if matches!(
            artifact,
            pqc_service::integrity::inspection::Artifact::Receiver { .. }
        ) {
            &f.receiver
        } else {
            &f.source
        };
        commit.complete_local_return(&sha, artifact, owner).unwrap();
    }
    eprintln!("repeated return completed: {:?}", f.cipher);
    commit
}
