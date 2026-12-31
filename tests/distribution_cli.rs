#![cfg(all(feature = "operator-cli", feature = "test-faults"))]
//! Disposable public test identities exercise the real private operator client.
use jsonwebtoken::{encode, Algorithm as JwtAlgorithm, EncodingKey, Header};
use pqc_service::{
    api::App,
    audit::Recipient,
    cluster::{Config, Node, Peer},
    envelope::StorageCipher,
    identity::IdentityManager,
    integrity::{self, Identity, TrustedKeys},
    operator::{self, Operator},
    profile::{Algorithm, Registry},
    shamir::{self, ManualUnseal},
    store::{KeyMetadata, Store},
};
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

fn private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn token(person: usize) -> String {
    let now = pqc_service::identity::now();
    let mut header = Header::new(JwtAlgorithm::RS256);
    header.kid = Some("fixture".into());
    encode(
        &header,
        &json!({"iss":"https://issuer.test","aud":"operators","sub":format!("person-{person}"),
        "iat":now,"exp":now+900,"amr":["mfa"],"auth_time":now,
        "jti":pqc_service::identity::fingerprint(&pqc_service::crypto::random::<16>().unwrap())}),
        &EncodingKey::from_rsa_pem(include_bytes!("fixtures/identity-public-test-key.pem"))
            .unwrap(),
    )
    .unwrap()
}
struct Fleet {
    apps: Vec<Arc<App>>,
    nodes: Vec<Arc<Node>>,
    servers: Vec<tokio::task::JoinHandle<()>>,
    configs: Vec<PathBuf>,
    token_file: PathBuf,
    shares: Vec<PathBuf>,
    _root: tempfile::TempDir,
}
impl Fleet {
    fn new(size: usize, cipher: StorageCipher) -> Self {
        let root = tempfile::Builder::new()
            .prefix("kl-distribution-")
            .tempdir_in("/tmp")
            .unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let prefix = if size == 5 {
            "raft-five-test"
        } else {
            "raft-test"
        };
        let scope = "distribution-cli";
        let generated = (1..=size)
            .map(|id| integrity::generate(scope, id as u64).unwrap())
            .collect::<Vec<_>>();
        let trust = TrustedKeys {
            version: 1,
            scope: scope.into(),
            keys: generated.iter().map(|g| g.public.clone()).collect(),
        };
        let trust_file = root.path().join("trust.json");
        private(&trust_file, &serde_json::to_vec(&trust).unwrap());
        let audit = Recipient::generate().unwrap();
        let recipient = root.path().join("audit-public.json");
        private(&recipient, &audit.recipient.public_document().unwrap());
        let jwks = root.path().join("jwks.json");
        private(
            &jwks,
            include_bytes!("fixtures/identity-public-test-key.jwks.json"),
        );
        let policy_file = root.path().join("identity.json");
        private(&policy_file,&serde_json::to_vec(&json!({"allow_classical_algorithms":true,
            "providers":[{"id":"people","kind":"human","issuer":"https://issuer.test","audience":"operators",
                "jwks_file":jwks,"allowed_algorithms":["RS256"]}],
            "operators":(1..=5).map(|id|json!({"id":format!("operator-{id}"),"provider":"people",
                "subject":format!("person-{id}"),"share_index":id,"roles":["status","unseal","seal","rekey","rotate-storage","identity-admin"]})).collect::<Vec<_>>(),
            "workloads":[]})).unwrap());
        let ports = (0..size)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect::<Vec<_>>();
        let peers = ports
            .iter()
            .enumerate()
            .map(|(i, listener)| {
                let pem = fs::read(fixtures.join(format!("{prefix}-node-{}.pem", i + 1))).unwrap();
                let cert = rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_slice()))
                    .next()
                    .unwrap()
                    .unwrap();
                Peer {
                    id: i as u64 + 1,
                    address: listener.local_addr().unwrap().to_string(),
                    server_name: "localhost".into(),
                    certificate_sha384: pqc_service::identity::fingerprint(cert.as_ref()),
                    additional_certificate_sha384: vec![],
                }
            })
            .collect::<Vec<_>>();
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<Value>(include_str!("../config/example.json")).unwrap()
                ["registry"]
                .clone(),
        )
        .unwrap();
        let token_file = root.path().join("token");
        private(&token_file, token(5).as_bytes());
        let share_values = shamir::split(&[27; 32], 3, 5).unwrap();
        let shares = share_values
            .iter()
            .enumerate()
            .map(|(i, share)| {
                let path = root.path().join(format!("share-{}.txt", i + 1));
                private(&path, share.encode().as_bytes());
                path
            })
            .collect();
        let mut apps = Vec::new();
        let mut nodes = Vec::new();
        let mut servers = Vec::new();
        let mut configs = Vec::new();
        for (i, listener) in ports.into_iter().enumerate() {
            let directory = root.path().join(format!("node-{}", i + 1));
            fs::create_dir(&directory).unwrap();
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
            let secret = directory.join("machine.json");
            private(&secret, generated[i].secret_document());
            let identity = Arc::new(
                Identity::load(&integrity::Config {
                    scope: scope.into(),
                    node_id: i as u64 + 1,
                    secret_key_file: secret,
                    trusted_keys_file: trust_file.clone(),
                    audit_recipient_file: recipient.clone(),
                })
                .unwrap(),
            );
            let key = directory.join("tls.key");
            private(
                &key,
                &fs::read(fixtures.join(format!("{prefix}-node-{}.key", i + 1))).unwrap(),
            );
            let config = Config {
                authority: None,
                cluster_id: scope.into(),
                node_id: i as u64 + 1,
                listen: listener.local_addr().unwrap(),
                directory: directory.clone(),
                certificate_file: fixtures.join(format!("{prefix}-node-{}.pem", i + 1)),
                private_key_file: key,
                ca_file: fixtures.join(format!("{prefix}-ca.pem")),
                peers: peers.clone(),
            };
            let store = Store::sealed_with_cipher(
                &directory.join("state.sqlite"),
                &registry,
                cipher,
                identity.clone(),
            )
            .unwrap();
            let node = Node::start_with_listener(
                config,
                directory.join("state.sqlite"),
                "distribution-cli",
                true,
                identity,
                store.denial_collector(),
                listener,
            )
            .unwrap();
            store.attach_cluster(node.clone()).unwrap();
            let identities =
                IdentityManager::load(policy_file.clone(), Default::default(), 5, 3, &store)
                    .unwrap();
            let app = Arc::new(App {
                store,
                identities,
                registry: registry.clone(),
                principals: vec![],
                http_capacity: Arc::new(tokio::sync::Semaphore::new(4)),
                capacity: Arc::new(tokio::sync::Semaphore::new(4)),
                operation_lock: Default::default(),
            });
            let socket = directory.join("operator.sock");
            let local = tokio::net::UnixListener::bind(&socket).unwrap();
            let route = operator::router(
                app.clone(),
                Arc::new(
                    Operator::with_identity_policy(ManualUnseal::Shamir {
                        threshold: 3,
                        shares: 5,
                        session_timeout_seconds: 600,
                    })
                    .unwrap(),
                ),
            );
            servers.push(tokio::spawn(async move {
                axum::serve(local, route).await.unwrap();
            }));
            pqc_service::cluster::start_monitor(&app);
            let client = directory.join("operator.json");
            private(
                &client,
                &serde_json::to_vec(
                    &json!({"operator_socket":socket,"operator_token_file":token_file}),
                )
                .unwrap(),
            );
            configs.push(client);
            apps.push(app);
            nodes.push(node);
        }
        Self {
            apps,
            nodes,
            servers,
            configs,
            token_file,
            shares,
            _root: root,
        }
    }
    async fn leader(&self, exclude: Option<usize>) -> usize {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            for (i, node) in self.nodes.iter().enumerate() {
                if Some(i) != exclude
                    && node.status().is_leader
                    && !node.status().faulted
                    && node.barrier(true).is_ok()
                {
                    return i;
                }
            }
            assert!(Instant::now() < deadline, "no majority leader");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    fn command(
        &self,
        node: usize,
        person: usize,
        command: &str,
        arguments: &[String],
    ) -> std::process::Output {
        private(&self.token_file, token(person).as_bytes());
        Command::new(env!("CARGO_BIN_EXE_pqc-control"))
            .arg(command)
            .arg(&self.configs[node])
            .args(arguments)
            .arg("--insecure-development")
            .output()
            .unwrap()
    }
    fn success(&self, node: usize, person: usize, command: &str, arguments: &[String]) -> Value {
        let output = self.command(node, person, command, arguments);
        assert!(
            output.status.success(),
            "operator client failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn approve(&self, node: usize, proposal: &Value) {
        for person in 1..=3 {
            self.success(
                node,
                person,
                "maintenance-share",
                &[
                    proposal["maintenance"]["session_id"]
                        .as_str()
                        .unwrap()
                        .into(),
                    proposal["maintenance"]["intent_sha384"]
                        .as_str()
                        .unwrap()
                        .into(),
                    "current".into(),
                    self.shares[person - 1].to_string_lossy().into_owned(),
                ],
            );
        }
    }
    fn commit(&self, node: usize, proposal: &Value) -> Value {
        self.success(
            node,
            5,
            "maintenance-commit",
            &[
                proposal["maintenance"]["session_id"]
                    .as_str()
                    .unwrap()
                    .into(),
                proposal["maintenance"]["intent_sha384"]
                    .as_str()
                    .unwrap()
                    .into(),
            ],
        )
    }
    async fn ready(&self, indices: &[usize], version: u32) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !indices.iter().all(|i| {
            self.apps[*i].store.is_available()
                && self.apps[*i].store.storage_key_version() == version
                && self.nodes[*i].status().key_ready
        }) {
            assert!(Instant::now() < deadline, "voter did not become key-ready");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
impl Drop for Fleet {
    fn drop(&mut self) {
        for server in &self.servers {
            server.abort();
        }
        for node in &self.nodes {
            node.shutdown();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.nodes.iter().any(|n| !n.status().faulted) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_distribution_cli_selects_exact_targets_and_reconciles_after_leader_loss() {
    for size in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let fleet = Fleet::new(size, cipher);
            let leader = fleet.leader(None).await;
            for person in 1..=3 {
                fleet.success(
                    leader,
                    person,
                    "unseal",
                    &[
                        fleet.shares[person - 1].to_string_lossy().into_owned(),
                        "--initialize".into(),
                    ],
                );
            }
            for i in 0..size {
                if i != leader {
                    for person in 1..=3 {
                        fleet.success(
                            i,
                            person,
                            "unseal",
                            &[fleet.shares[person - 1].to_string_lossy().into_owned()],
                        );
                    }
                }
            }
            let profile = fleet.apps[leader]
                .registry
                .profiles
                .iter()
                .find(|p| p.algorithm == Algorithm::MlDsa87)
                .unwrap()
                .clone();
            let (public, secret) = pqc_service::crypto::generate(&profile.algorithm).unwrap();
            fleet.apps[leader]
                .store
                .insert(
                    KeyMetadata {
                        tenant: "cli-test".into(),
                        id: "preserved".into(),
                        profile,
                        public_key: public,
                        created_at: pqc_service::identity::now(),
                        replaces: None,
                    },
                    &secret,
                )
                .unwrap();
            let targets = (0..size)
                .filter(|i| *i != leader)
                .map(|i| (i + 1).to_string())
                .collect::<Vec<_>>();
            assert!(!fleet
                .command(
                    leader,
                    5,
                    "rotate-storage-start",
                    &[
                        "availability".into(),
                        targets[0].clone(),
                        targets[0].clone()
                    ]
                )
                .status
                .success());
            let arguments = std::iter::once("availability".into())
                .chain(targets)
                .collect::<Vec<_>>();
            let started = fleet.success(leader, 5, "rotate-storage-start", &arguments);
            let saved = fleet._root.path().join("approved-session.json");
            private(&saved, &serde_json::to_vec(&started).unwrap());
            fleet.approve(leader, &started);
            let committed = fleet.commit(leader, &started);
            assert_eq!(committed["maintenance_result"]["excluded_nodes"], json!([]));
            fleet.ready(&(0..size).collect::<Vec<_>>(), 2).await;
            for app in &fleet.apps {
                assert!(
                    app.store
                        .load("cli-test", "preserved")
                        .unwrap()
                        .secret
                        .as_slice()
                        == secret.as_slice(),
                    "customer material changed"
                );
            }
            fleet.nodes[leader].shutdown();
            let successor = fleet.leader(Some(leader)).await;
            let outcome = fleet.success(
                successor,
                5,
                "maintenance-outcome",
                &[saved.to_string_lossy().into_owned()],
            );
            assert_eq!(outcome["outcome"], "committed");
            assert_eq!(
                outcome["receipt"]["intent_sha384"],
                started["maintenance"]["intent_sha384"]
            );
            let recovery = fleet.success(
                successor,
                5,
                "rotate-storage-start",
                &["compromise-recovery".into()],
            );
            fleet.approve(successor, &recovery);
            let committed = fleet.commit(successor, &recovery);
            assert_eq!(
                committed["maintenance_result"]["excluded_nodes"]
                    .as_array()
                    .unwrap()
                    .len(),
                size - 1
            );
            assert!(
                fleet.apps[successor]
                    .store
                    .load("cli-test", "preserved")
                    .unwrap()
                    .secret
                    .as_slice()
                    == secret.as_slice(),
                "customer material changed"
            );
        }
    }
}
