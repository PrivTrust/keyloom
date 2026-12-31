#![cfg(feature = "operator-cli")]
//! Actual daemon/CLI interoperability, not a mock of the source exchange.
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use pqc_service::{
    cluster::{
        authority::{
            enrollment,
            successor::{Chain, Proposal},
            FoundingRoot, Preparation,
        },
        membership_planning::Input,
        Config, Peer,
    },
    identity::IdentityManager,
    integrity::{Identity, Purpose, TrustedKeys},
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader},
    net::{SocketAddr, TcpListener},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{mpsc, Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

struct Process {
    child: Child,
    log: PathBuf,
}
impl Drop for Process {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if let Ok(log) = fs::read_to_string(&self.log) {
                eprintln!(
                    "process diagnostic {}: {:?}",
                    self.log.display(),
                    log.lines().rev().take(12).collect::<Vec<_>>()
                );
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Process {
    fn terminate(&mut self) {
        assert!(Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap()
            .success());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "{}",
                    fs::read_to_string(&self.log).unwrap()
                );
                break;
            }
            assert!(Instant::now() < deadline, "target shutdown timed out");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
fn private(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
fn save(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn token(person: usize) -> String {
    let now = pqc_service::identity::now();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("fixture".into());
    encode(&header,&json!({"iss":"https://issuer.test","aud":"operators","sub":format!("person-{person}"),"iat":now,"exp":now+900,"auth_time":now,"amr":["mfa"],"jti":format!("operator-{person}-{}",pqc_service::identity::fingerprint(&pqc_service::crypto::random::<16>().unwrap()))}),
        &EncodingKey::from_rsa_pem(include_bytes!("fixtures/identity-public-test-key.pem")).unwrap()).unwrap()
}
fn cli(args: &[&str]) -> Output {
    pace_operator(args.get(1).copied());
    eprintln!("control operation {}", args[0]);
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
    command.args(args);
    if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
        command.arg("--insecure-development");
    }
    command.output().unwrap()
}
// Membership ceremonies deliberately exercise many operator calls. Leave room
// for startup's own requests under the unchanged 60-request/minute service cap.
fn pace_operator(config: Option<&str>) {
    static LAST: OnceLock<Mutex<BTreeMap<PathBuf, Instant>>> = OnceLock::new();
    let Some(config) = config.map(Path::new) else {
        return;
    };
    if !config
        .parent()
        .and_then(Path::parent)
        .is_some_and(|p| p.join("pace-operator-calls").exists())
    {
        return;
    }
    let Some(socket) = fs::read(config)
        .ok()
        .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
        .and_then(|v| v["operator_socket"].as_str().map(PathBuf::from))
    else {
        return;
    };
    let mut last = LAST.get_or_init(Default::default).lock().unwrap();
    if let Some(previous) = last.get(&socket) {
        if let Some(wait) = Duration::from_secs(2).checked_sub(previous.elapsed()) {
            std::thread::sleep(wait);
        }
    }
    last.insert(socket, Instant::now());
}
fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}; response: {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
struct Fixture {
    founding: usize,
    configs: Vec<PathBuf>,
    values: Vec<Value>,
    operators: Vec<Vec<PathBuf>>,
    tokens: Vec<PathBuf>,
    root: FoundingRoot,
    servers: Vec<Process>,
    target_reservations: Mutex<Vec<Option<TcpListener>>>,
    receiver: Option<AuditFixture>,
    dir: tempfile::TempDir,
}
struct AuditFixture {
    configuration: PathBuf,
    trust: PathBuf,
    database_id: String,
    address: SocketAddr,
    ca: PathBuf,
    certificate_sha384: String,
    reservation: Mutex<Option<TcpListener>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let evidence = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target/validation/promotion-process-failures")
                .join(pqc_service::identity::now().to_string());
            let _ = fs::create_dir_all(&evidence);
            if let Ok(entries) = fs::read_dir(self.dir.path()) {
                for entry in entries.flatten() {
                    if entry.path().extension().is_some_and(|ext| ext == "log") {
                        let _ = fs::copy(entry.path(), evidence.join(entry.file_name()));
                    }
                }
            }
            for process in &self.servers {
                if let Ok(log) = fs::read_to_string(&process.log) {
                    eprintln!(
                        "source diagnostic {}: {:?}",
                        process.log.display(),
                        log.lines().rev().take(12).collect::<Vec<_>>()
                    );
                }
            }
        }
    }
}
impl Fixture {
    fn new(cipher: &str, audit: bool) -> Self {
        Self::with_members(cipher, audit, 4)
    }
    fn with_members(cipher: &str, audit: bool, members: usize) -> Self {
        Self::with_roster(cipher, audit, members, 3)
    }
    fn with_roster(cipher: &str, audit: bool, members: usize, founding: usize) -> Self {
        Self::with_roster_and_shared_signers(cipher, audit, members, founding, false)
    }
    fn with_roster_and_shared_signers(
        cipher: &str,
        audit: bool,
        members: usize,
        founding: usize,
        allow_new_shared_signers: bool,
    ) -> Self {
        assert!([3, 5].contains(&founding));
        assert!((founding..=5).contains(&members));
        assert!(!audit || members == 4);
        let certificates = if members == 5 {
            "raft-five-test"
        } else {
            "raft-test"
        };
        let dir = tempfile::tempdir().unwrap();
        {
            fs::write(dir.path().join("pace-operator-calls"), b"test fixture\n").unwrap();
        }
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let scope = "learner-process";
        let materials = (1..=members)
            .map(|id| pqc_service::integrity::generate(scope, id as u64).unwrap())
            .collect::<Vec<_>>();
        let trust = TrustedKeys {
            version: 1,
            scope: scope.into(),
            keys: materials[..founding]
                .iter()
                .map(|m| {
                    let mut key = m.public.clone();
                    key.purposes = Some(
                        pqc_service::integrity::rollover::PURPOSES
                            .into_iter()
                            .collect(),
                    );
                    key
                })
                .collect(),
        };
        let trust_file = dir.path().join("founding-trust.json");
        save(&trust_file, &serde_json::to_vec(&trust).unwrap());
        let recipient = pqc_service::audit::Recipient::generate().unwrap();
        let recipient_file = dir.path().join("recipient.json");
        save(
            &recipient_file,
            &recipient.recipient.public_document().unwrap(),
        );
        let audit_receiver = audit.then(|| {
            let material = pqc_service::integrity::generate("learner-audit-receiver", 1).unwrap();
            let secret = dir.path().join("receiver-private.json");
            let public = dir.path().join("receiver-trust.json");
            save(&secret, material.secret_document());
            save(
                &public,
                &serde_json::to_vec(&TrustedKeys {
                    version: 1,
                    scope: "learner-audit-receiver".into(),
                    keys: vec![material.public.clone()],
                })
                .unwrap(),
            );
            let receiver_identity = pqc_service::integrity::Config {
                    scope: "learner-audit-receiver".into(),
                    node_id: 1,
                    secret_key_file: secret,
                    trusted_keys_file: public.clone(),
                    audit_recipient_file: recipient_file.clone(),
                };
            let receiver = Arc::new(Identity::load(&receiver_identity).unwrap());
            let producers_file = dir.path().join("receiver-producers.json");
            save(
                &producers_file,
                &serde_json::to_vec(&TrustedKeys {
                    version: 1,
                    scope: scope.into(),
                    keys: materials.iter().map(|m| {
                        let mut key = m.public.clone();
                        let mut purposes = BTreeSet::from([Purpose::LocalAudit, Purpose::AuditDelivery]);
                        if key.node_id != 4 || allow_new_shared_signers {
                            purposes.insert(Purpose::AuditEvent);
                        }
                        key.purposes = Some(purposes);
                        key
                    }).collect(),
                })
                .unwrap(),
            );
            let mut archive = pqc_service::audit_receiver::Receiver::create(
                &dir.path().join("receiver.sqlite"),
                receiver,
                pqc_service::integrity::Trust::load(scope, &producers_file).unwrap(),
                pqc_service::audit_receiver::Limits {
                    records: 1000,
                    envelope_bytes: 16 * 1024 * 1024,
                },
            )
            .unwrap();
            let id = archive.statistics().unwrap().database_id;
            let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = reservation.local_addr().unwrap();
            let certificate = fixtures.join("raft-five-test-node-5.pem");
            let certificate_bytes = fs::read(&certificate).unwrap();
            let parsed = rustls_pemfile::certs(&mut BufReader::new(certificate_bytes.as_slice()))
                .next().unwrap().unwrap();
            let certificate_sha384 = pqc_service::identity::fingerprint(parsed.as_ref());
            let key = dir.path().join("receiver-tls.key");
            save(&key, &fs::read(fixtures.join("raft-five-test-node-5.key")).unwrap());
            let clients = (1..=4).map(|node| {
                let bytes = fs::read(fixtures.join(format!("raft-test-node-{node}.pem"))).unwrap();
                let cert = rustls_pemfile::certs(&mut BufReader::new(bytes.as_slice())).next().unwrap().unwrap();
                json!({"node_id":node,"sha384":[pqc_service::identity::fingerprint(cert.as_ref())]})
            }).collect::<Vec<_>>();
            let configuration = dir.path().join("receiver-config.json");
            save(&configuration, &serde_json::to_vec(&json!({
                "database":dir.path().join("receiver.sqlite"),"identity":receiver_identity,
                "producers":{"scope":scope,"trusted_keys_file":producers_file},
                "limits":{"records":1000,"envelope_bytes":16*1024*1024},
                "transport":{"listen":address,"certificate_file":certificate,"private_key_file":key,
                    "client_ca_file":fixtures.join("raft-test-ca.pem"),"clients":clients,
                    "max_connections":8,"timeout_ms":5000}
            })).unwrap());
            AuditFixture { configuration, trust: public, database_id: id, address,
                ca: fixtures.join("raft-five-test-ca.pem"), certificate_sha384,
                reservation: Mutex::new(Some(reservation)) }
        });
        let jwks = dir.path().join("jwks.json");
        save(
            &jwks,
            include_bytes!("fixtures/identity-public-test-key.jwks.json"),
        );
        let policy = dir.path().join("identity.json");
        save(&policy,&serde_json::to_vec(&json!({"allow_classical_algorithms":true,
            "providers":[{"id":"people","kind":"human","issuer":"https://issuer.test","audience":"operators","jwks_file":jwks,"allowed_algorithms":["RS256"]},
                {"id":"apps","kind":"workload","issuer":"https://issuer.test","audience":"apps","jwks_file":jwks,"allowed_algorithms":["RS256"]}],
            "operators":(1..=5).map(|i|json!({"id":format!("operator-{i}"),"provider":"people","subject":format!("person-{i}"),"share_index":i,"roles":["status","unseal","seal","identity-admin","membership-admin","rotate-storage"]})).collect::<Vec<_>>(),
            "workloads":[{"id":"example-app","provider":"apps","subject":"app"}]})).unwrap());
        let digest = IdentityManager::inspect_public_configuration(
            &policy,
            &BTreeSet::from(["example-app".into()]),
            5,
            3,
        )
        .unwrap();
        let reserved = (0..founding)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect::<Vec<_>>();
        let peers = reserved
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let pem =
                    fs::read(fixtures.join(format!("{certificates}-node-{}.pem", i + 1))).unwrap();
                let cert = rustls_pemfile::certs(&mut BufReader::new(pem.as_slice()))
                    .next()
                    .unwrap()
                    .unwrap();
                Peer {
                    id: i as u64 + 1,
                    address: l.local_addr().unwrap().to_string(),
                    server_name: "localhost".into(),
                    certificate_sha384: pqc_service::identity::fingerprint(cert.as_ref()),
                    additional_certificate_sha384: vec![],
                }
            })
            .collect::<Vec<_>>();
        // Keep target test ports outside the usual ephemeral range, preventing
        // source connection attempts from claiming the target bind during exec.
        let target_listeners = (founding..members)
            .map(|_| {
                (20000..30000)
                    .find_map(|port| TcpListener::bind(("127.0.0.1", port)).ok())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let tokens = (1..=5)
            .map(|person| {
                let p = dir.path().join(format!("operator-{person}.jwt"));
                save(&p, token(person).as_bytes());
                p
            })
            .collect::<Vec<_>>();
        let mut values = Vec::new();
        let mut configs = Vec::new();
        let mut clusters = Vec::new();
        let mut operators = Vec::new();
        for i in 0..members {
            let node = dir.path().join(format!("node-{}", i + 1));
            private(&node);
            private(&node.join("run"));
            private(&node.join("admin"));
            if i < founding {
                private(&node.join("raft"));
            }
            let secret = node.join("machine-private.json");
            save(&secret, materials[i].secret_document());
            let node_trust = if i >= founding {
                let path = node.join("machine-trust.json");
                save(
                    &path,
                    &serde_json::to_vec(&TrustedKeys {
                        version: 1,
                        scope: scope.into(),
                        keys: vec![materials[i].public.clone()],
                    })
                    .unwrap(),
                );
                path
            } else {
                trust_file.clone()
            };
            let integrity = pqc_service::integrity::Config {
                scope: scope.into(),
                node_id: i as u64 + 1,
                secret_key_file: secret,
                trusted_keys_file: node_trust,
                audit_recipient_file: recipient_file.clone(),
            };
            let key = node.join("tls.key");
            fs::copy(
                fixtures.join(format!("{certificates}-node-{}.key", i + 1)),
                &key,
            )
            .unwrap();
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            let cluster = Config {
                cluster_id: scope.into(),
                node_id: i as u64 + 1,
                listen: if i >= founding {
                    target_listeners[i - founding].local_addr().unwrap()
                } else {
                    reserved[i].local_addr().unwrap()
                },
                directory: if i >= founding {
                    node.join("current/raft")
                } else {
                    node.join("raft")
                },
                certificate_file: fixtures.join(format!("{certificates}-node-{}.pem", i + 1)),
                private_key_file: key,
                ca_file: fixtures.join(format!("{certificates}-ca.pem")),
                peers: peers.clone(),
                authority: None,
            };
            let mut value: Value =
                serde_json::from_str(include_str!("../config/example.json")).unwrap();
            value["socket"] = json!(node.join("run/api.sock"));
            value["operator_socket"] = json!(node.join("admin/operator.sock"));
            value["database"] = json!(if i >= founding {
                node.join("current/application.sqlite")
            } else {
                node.join("state.sqlite")
            });
            value["integrity"] = serde_json::to_value(&integrity).unwrap();
            value["identity_file"] = json!(policy);
            value["operator_token_file"] = Value::Null;
            value["storage_cipher"] = cipher.into();
            value["cluster"] = serde_json::to_value(&cluster).unwrap();
            if let Some(receiver) = &audit_receiver {
                let publisher_file = node.join("publisher.json");
                save(&publisher_file, &serde_json::to_vec(&json!({
                    "receiver":{"scope":"learner-audit-receiver","trusted_keys_file":receiver.trust},
                    "receiver_database_id":receiver.database_id,
                    "transport":{"address":receiver.address,"server_name":"localhost",
                        "server_ca_file":receiver.ca,
                        "server_sha384":[receiver.certificate_sha384],
                        "certificate_file":cluster.certificate_file,"private_key_file":cluster.private_key_file,
                        "timeout_ms":3000},
                    "poll_ms":500,"retry_min_ms":500,"retry_max_ms":1000,"batch_size":16
                })).unwrap());
                let identity = Arc::new(Identity::load(&integrity).unwrap());
                let publisher =
                    pqc_service::audit_publisher::Prepared::load(&publisher_file, identity.clone())
                        .unwrap();
                let descriptor = pqc_service::local_audit::Prepared::provision(
                    &node.join("local-audit"),
                    identity,
                    serde_json::from_value(json!(cipher)).unwrap(),
                    Some(&publisher),
                )
                .unwrap();
                let local_file = node.join("local-audit.json");
                save(&local_file, &serde_json::to_vec(&descriptor).unwrap());
                value["audit_delivery_file"] = json!(publisher_file);
                value["local_audit_file"] = json!(local_file);
            } else {
                let identity = Arc::new(Identity::load(&integrity).unwrap());
                let descriptor = pqc_service::local_audit::Prepared::provision(
                    &node.join("local-audit"),
                    identity,
                    serde_json::from_value(json!(cipher)).unwrap(),
                    None,
                )
                .unwrap();
                let local_file = node.join("local-audit.json");
                save(&local_file, &serde_json::to_vec(&descriptor).unwrap());
                value["local_audit_file"] = json!(local_file);
            }
            let op=(0..5).map(|person|{let path=node.join(format!("person-{}.json",person+1));save(&path,&serde_json::to_vec(&json!({"operator_socket":value["operator_socket"],"operator_token_file":tokens[person]})).unwrap());path}).collect();
            operators.push(op);
            clusters.push(cluster);
            configs.push(node.join("config.json"));
            values.push(value);
        }
        let root = FoundingRoot::prepare(Preparation {
            version: 1,
            cluster: clusters[0].clone(),
            founding_keys: trust,
            identity_policy_sha384: digest,
            minimum_distinct_approvers: 2,
        })
        .unwrap();
        let root_file = dir.path().join("root.json");
        save(&root_file, &root.encode().unwrap());
        for i in 0..members {
            clusters[i].authority = Some(pqc_service::cluster::authority::Pin {
                document_file: root_file.clone(),
                root_sha384: root.summary().unwrap().root_sha384,
            });
            values[i]["cluster"] = serde_json::to_value(&clusters[i]).unwrap();
            save(&configs[i], &serde_json::to_vec(&values[i]).unwrap());
        }
        let mut servers = Vec::new();
        for (i, reservation) in reserved.into_iter().enumerate() {
            // Each reservation stays held until immediately before its own
            // child starts, minimizing time without source-port ownership.
            drop(reservation);
            let log = dir.path().join(format!("source-{}.log", i + 1));
            let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-service"));
            command
                .arg(&configs[i])
                .arg("--bootstrap-raft")
                .stdout(Stdio::null())
                .stderr(fs::File::create(&log).unwrap());
            if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
                command.arg("--insecure-development");
            }
            servers.push(Process {
                child: command.spawn().unwrap(),
                log,
            });
        }
        Self {
            founding,
            dir,
            configs,
            values,
            operators,
            tokens,
            root,
            servers,
            target_reservations: Mutex::new(target_listeners.into_iter().map(Some).collect()),
            receiver: audit_receiver,
        }
    }
    fn local_statistics(&self) -> pqc_service::local_audit::Statistics {
        let local: pqc_service::local_audit::Descriptor = serde_json::from_slice(
            &fs::read(self.values[3]["local_audit_file"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let publisher: pqc_service::audit_publisher::Config = serde_json::from_slice(
            &fs::read(self.values[3]["audit_delivery_file"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let receiver = pqc_service::integrity::Trust::load(
            &publisher.receiver.scope,
            &publisher.receiver.trusted_keys_file,
        )
        .unwrap();
        let mut outbox = pqc_service::local_audit::LocalOutbox::open(
            &local,
            Arc::new(
                Identity::load(
                    &serde_json::from_value(self.values[3]["integrity"].clone()).unwrap(),
                )
                .unwrap(),
            ),
            serde_json::from_value(self.values[3]["storage_cipher"].clone()).unwrap(),
            Some((&receiver, &publisher.receiver_database_id)),
        )
        .unwrap();
        outbox.statistics().unwrap()
    }
    fn receiver_start(&self) -> Process {
        let receiver = self.receiver.as_ref().unwrap();
        receiver.reservation.lock().unwrap().take();
        let log = self
            .dir
            .path()
            .join(format!("receiver-{}.log", pqc_service::identity::now()));
        let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-audit-receiver"));
        command
            .arg(&receiver.configuration)
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log).unwrap());
        if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
            command.arg("--insecure-development");
        }
        let mut process = Process {
            child: command.spawn().unwrap(),
            log,
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(
                process.child.try_wait().unwrap().is_none(),
                "{}",
                fs::read_to_string(&process.log).unwrap()
            );
            if fs::read_to_string(&process.log)
                .unwrap()
                .lines()
                .any(|line| {
                    serde_json::from_str::<Value>(line).is_ok_and(|v| v["state"] == "listening")
                })
            {
                return process;
            }
            assert!(Instant::now() < deadline, "receiver startup timed out");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    fn archive_statistics(&self) -> pqc_service::audit_receiver::Statistics {
        let config = pqc_service::audit_transport::ReceiverConfiguration::load(
            &self.receiver.as_ref().unwrap().configuration,
        )
        .unwrap();
        let mut archive = pqc_service::audit_receiver::Receiver::open(
            &config.database,
            Arc::new(Identity::load(&config.identity).unwrap()),
            pqc_service::integrity::Trust::load(
                &config.producers.scope,
                &config.producers.trusted_keys_file,
            )
            .unwrap(),
            config.limits,
        )
        .unwrap();
        archive.statistics().unwrap()
    }
    fn assert_archived_local(&self, minimum: u64) {
        let statistics = self.archive_statistics();
        assert!(!statistics.retention_enabled);
        assert!(statistics.counter > 0);
        let config = pqc_service::audit_transport::ReceiverConfiguration::load(
            &self.receiver.as_ref().unwrap().configuration,
        )
        .unwrap();
        // The stopped archive has just passed its signed custody/inventory
        // verification. Non-retention mode has no configured stream statistics.
        let db = rusqlite::Connection::open_with_flags(
            &config.database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let (first, last, count): (i64, i64, i64) = db.query_row(
            "SELECT COALESCE(min(sequence),0),COALESCE(max(sequence),0),count(*) FROM received WHERE source_scope=?1 AND stream='local' AND stream_node='4'",
            [&config.producers.scope], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).unwrap();
        assert!(
            u64::try_from(last).unwrap() >= minimum,
            "receiver lacks the acknowledged learner prefix"
        );
        assert_eq!(first, 1);
        assert_eq!(
            count, last,
            "local stream contains gaps or duplicate sequences"
        );
    }
    fn wait_delivery(&self, target: &mut Process, receiver: &mut Process, sequence: u64) {
        let deadline = Instant::now() + Duration::from_secs(75);
        loop {
            assert!(
                target.child.try_wait().unwrap().is_none(),
                "target stopped during delivery"
            );
            assert!(
                receiver.child.try_wait().unwrap().is_none(),
                "receiver stopped during delivery"
            );
            if fs::read_to_string(&target.log)
                .unwrap()
                .lines()
                .any(|line| {
                    serde_json::from_str::<Value>(line).is_ok_and(|v| {
                        v["component"] == "local_audit"
                            && v["durable_state"]["acknowledged"]
                                .as_u64()
                                .is_some_and(|n| n >= sequence)
                    })
                })
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "learner local audit delivery did not advance: {:?}",
                fs::read_to_string(&receiver.log)
                    .unwrap()
                    .lines()
                    .rev()
                    .take(5)
                    .collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    fn leader(&mut self) -> usize {
        self.leader_excluding(None)
    }
    fn leader_excluding(&mut self, stopped: Option<usize>) -> usize {
        let deadline = Instant::now() + Duration::from_secs(25);
        loop {
            for i in 0..self.founding {
                if stopped == Some(i) {
                    continue;
                }
                assert!(
                    self.servers[i].child.try_wait().unwrap().is_none(),
                    "{}",
                    fs::read_to_string(&self.servers[i].log).unwrap()
                );
                let out = cli(&["status", self.operators[i][0].to_str().unwrap()]);
                if out.status.success() {
                    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
                    if value["cluster"]["is_leader"] == true {
                        return i;
                    }
                }
            }
            assert!(Instant::now() < deadline, "source election timed out");
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    fn unseal(&mut self) -> usize {
        let leader = self.leader();
        let shares = pqc_service::shamir::split(&[91; 32], 3, 5).unwrap();
        for node in std::iter::once(leader).chain((0..self.founding).filter(|i| *i != leader)) {
            for (person, share) in shares.iter().enumerate().take(3) {
                eprintln!("source unseal: node={}, share={}", node + 1, person + 1);
                let path = self.dir.path().join(format!("share-{}.txt", person + 1));
                save(&path, share.encode().as_bytes());
                let mut args = vec![
                    "unseal",
                    self.operators[node][person].to_str().unwrap(),
                    path.to_str().unwrap(),
                ];
                if node == leader {
                    args.push("--initialize");
                }
                success(cli(&args));
            }
        }
        leader
    }
    fn admit(&self, leader: usize) {
        self.admit_at(self.founding, leader)
    }
    fn admit_at(&self, target: usize, leader: usize) {
        let joiner = Identity::load(
            &serde_json::from_value(self.values[target]["integrity"].clone()).unwrap(),
        )
        .unwrap();
        eprintln!("source learner admission {}", target + 1);
        let root_pin = self.root.summary().unwrap().root_sha384;
        let path = self
            .dir
            .path()
            .join(format!("current-chain-{}.json", target + 1));
        success(cli(&[
            "membership-chain",
            self.operators[leader][2].to_str().unwrap(),
            &root_pin,
            path.to_str().unwrap(),
        ]));
        let effective = Chain::load(&path, &root_pin)
            .unwrap()
            .verify(&root_pin)
            .unwrap();
        let status = effective.status().unwrap();
        let plan = serde_json::from_value::<Input>(json!({"version":1,
            "configuration":status["authority"]["configuration"],
            "retired_node_ids":status["authority"]["retired_node_ids"],
            "action":{"operation":"admit-learner","node_id":target+1}}))
        .unwrap()
        .prepare()
        .unwrap();
        let mut members = effective.status().unwrap()["authority"]["members"]
            .as_array()
            .unwrap()
            .clone();
        let pem = fs::read(
            self.values[target]["cluster"]["certificate_file"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let cert = rustls_pemfile::certs(&mut BufReader::new(pem.as_slice()))
            .next()
            .unwrap()
            .unwrap();
        let binding = enrollment::prepare_instance(&joiner).unwrap();
        members.push(json!({"node_id":target+1,"role":"learner","address":self.values[target]["cluster"]["listen"],"server_name":"localhost","certificate_sha384":[pqc_service::identity::fingerprint(cert.as_ref())],"machine_key_id":joiner.key_id(),"admission_instance_id":binding.instance_id}));
        let mut public = joiner.public_document().unwrap();
        public.keys[0].purposes = Some(
            [
                Purpose::RaftEntry,
                Purpose::RaftHardState,
                Purpose::StateManifest,
                Purpose::Snapshot,
                Purpose::LocalAudit,
                Purpose::LocalAuditState,
                Purpose::AuditEvent,
                Purpose::MembershipPossession,
            ]
            .into(),
        );
        let mut keys: TrustedKeys =
            serde_json::from_slice(&effective.encode_trust().unwrap()).unwrap();
        keys.keys.push(public.keys.remove(0));
        let candidate = effective
            .prepare(
                serde_json::from_value::<Proposal>(
                    json!({"version":1,"plan":plan,"members":members,"active_keys":keys}),
                )
                .unwrap(),
            )
            .unwrap();
        let file = self
            .dir
            .path()
            .join(format!("candidate-{}.json", target + 1));
        save(&file, &candidate.encode().unwrap());
        let start = success(cli(&[
            "membership-start",
            self.operators[leader][0].to_str().unwrap(),
            file.to_str().unwrap(),
        ]));
        let id = start["pending"]["operation_id"].as_str().unwrap();
        let intent = start["pending"]["intent_sha384"].as_str().unwrap();
        for person in 0..2 {
            success(cli(&[
                "membership-approve",
                self.operators[leader][person].to_str().unwrap(),
                id,
                intent,
            ]));
        }
        let proof = self
            .dir
            .path()
            .join(format!("possession-{}.json", target + 1));
        save(
            &proof,
            &serde_json::to_vec(&candidate.possession(&joiner).unwrap()).unwrap(),
        );
        let accepted = success(cli(&[
            "membership-commit",
            self.operators[leader][2].to_str().unwrap(),
            id,
            intent,
            proof.to_str().unwrap(),
        ]));
        assert_eq!(accepted["state"], "proposal_accepted", "{accepted}");
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let out = cli(&[
                "membership-outcome",
                self.operators[leader][2].to_str().unwrap(),
                id,
                intent,
            ]);
            if out.status.success()
                && serde_json::from_slice::<Value>(&out.stdout).unwrap()["state"] == "committed"
            {
                break;
            }
            if Instant::now() >= deadline {
                eprintln!(
                    "admission lookup reply: {}",
                    String::from_utf8_lossy(&out.stdout)
                );
                for node in 0..self.founding {
                    let status = cli(&["status", self.operators[node][0].to_str().unwrap()]);
                    eprintln!(
                        "admission source {} status: {}",
                        node + 1,
                        String::from_utf8_lossy(&status.stdout)
                    );
                }
                panic!("admission outcome timed out");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    fn target(&self, leader: usize, command: &str, journal: &Path) -> Process {
        self.target_at(self.founding, leader, command, journal)
    }
    // Reconcile the original intent even when its submitting leader removes itself.
    fn commit_membership(&self, leader: usize, builder: &str, ids: &[usize], survivors: &[usize]) {
        let attempt =
            pqc_service::identity::fingerprint(&pqc_service::crypto::random::<16>().unwrap());
        let pin = self.root.summary().unwrap().root_sha384;
        let chain = self.dir.path().join(format!("{attempt}-chain.json"));
        let candidate = self.dir.path().join(format!("{attempt}-candidate.json"));
        success(cli(&[
            "membership-chain",
            self.operators[leader][2].to_str().unwrap(),
            &pin,
            chain.to_str().unwrap(),
        ]));
        let nodes: Vec<_> = ids.iter().map(ToString::to_string).collect();
        let mut args = vec![
            builder,
            chain.to_str().unwrap(),
            &pin,
            candidate.to_str().unwrap(),
        ];
        args.extend(nodes.iter().map(String::as_str));
        success(cli(&args));
        let started = success(cli(&[
            "membership-start",
            self.operators[leader][0].to_str().unwrap(),
            candidate.to_str().unwrap(),
        ]));
        let id = started["pending"]["operation_id"].as_str().unwrap();
        let intent = started["pending"]["intent_sha384"].as_str().unwrap();
        for person in 0..2 {
            success(cli(&[
                "membership-approve",
                self.operators[leader][person].to_str().unwrap(),
                id,
                intent,
            ]));
        }
        let submitted = cli(&[
            "membership-commit",
            self.operators[leader][2].to_str().unwrap(),
            id,
            intent,
        ]);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            for node in std::iter::once(&leader).chain(survivors) {
                let out = cli(&[
                    "membership-outcome",
                    self.operators[*node][2].to_str().unwrap(),
                    id,
                    intent,
                ]);
                if out.status.success()
                    && serde_json::from_slice::<Value>(&out.stdout)
                        .is_ok_and(|v| v["state"] == "committed")
                {
                    return;
                }
            }
            assert!(
                Instant::now() < deadline,
                "original membership intent unresolved: id={id}, intent={intent}, submission={}",
                String::from_utf8_lossy(&submitted.stdout)
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    fn change_voters(&self, leader: usize, operation: &str) -> Value {
        let attempt = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root_pin = self.root.summary().unwrap().root_sha384;
        let chain_file = self
            .dir
            .path()
            .join(format!("{operation}-{attempt}-chain.json"));
        success(cli(&[
            "membership-chain",
            self.operators[leader][2].to_str().unwrap(),
            &root_pin,
            chain_file.to_str().unwrap(),
        ]));
        let file = self
            .dir
            .path()
            .join(format!("{operation}-{attempt}-candidate.json"));
        if operation == "promote-learners" {
            success(cli(&[
                "membership-promotion-prepare",
                chain_file.to_str().unwrap(),
                &root_pin,
                file.to_str().unwrap(),
                "4",
                "5",
            ]));
        } else {
            success(cli(&[
                "membership-promotion-complete-prepare",
                chain_file.to_str().unwrap(),
                &root_pin,
                file.to_str().unwrap(),
            ]));
        }
        let start = success(cli(&[
            "membership-start",
            self.operators[leader][0].to_str().unwrap(),
            file.to_str().unwrap(),
        ]));
        let id = start["pending"]["operation_id"].as_str().unwrap();
        let intent = start["pending"]["intent_sha384"].as_str().unwrap();
        for person in 0..2 {
            success(cli(&[
                "membership-approve",
                self.operators[leader][person].to_str().unwrap(),
                id,
                intent,
            ]));
        }
        let submission = cli(&[
            "membership-commit",
            self.operators[leader][2].to_str().unwrap(),
            id,
            intent,
        ]);
        let accepted: Value =
            serde_json::from_slice(&submission.stdout).expect("membership submission response");
        if accepted["state"] == "outcome_unknown" {
            let lookup = success(cli(&[
                "membership-outcome",
                self.operators[leader][2].to_str().unwrap(),
                id,
                intent,
            ]));
            assert_eq!(lookup["state"], "not_observed");
            // This intentional refusal occurs before packet submission. Close
            // its local tracker explicitly; cancellation never rolls back Raft.
            success(cli(&[
                "membership-cancel",
                self.operators[leader][2].to_str().unwrap(),
                id,
                intent,
            ]));
            return accepted;
        }
        assert_eq!(accepted["state"], "proposal_accepted");
        assert!(
            submission.status.success(),
            "{}",
            String::from_utf8_lossy(&submission.stderr)
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let out = cli(&[
                "membership-outcome",
                self.operators[leader][2].to_str().unwrap(),
                id,
                intent,
            ]);
            if out.status.success()
                && serde_json::from_slice::<Value>(&out.stdout).unwrap()["state"] == "committed"
            {
                break;
            }
            assert!(Instant::now() < deadline, "{operation} outcome timed out");
            std::thread::sleep(Duration::from_millis(100));
        }
        accepted
    }
    fn customer(&self, node: usize, path: &str, body: Value) -> (u16, Value) {
        use http_body_util::BodyExt;
        let now = pqc_service::identity::now();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("fixture".into());
        let token = encode(
            &header,
            &json!({"iss":"https://issuer.test","aud":"apps","sub":"app",
            "iat":now,"exp":now+60,"jti":format!("workload-{now}-{node}")}),
            &EncodingKey::from_rsa_pem(include_bytes!("fixtures/identity-public-test-key.pem"))
                .unwrap(),
        )
        .unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(30), async {
                    let stream = tokio::net::UnixStream::connect(
                        self.values[node]["socket"].as_str().unwrap(),
                    )
                    .await
                    .unwrap();
                    let (mut sender, connection) =
                        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                            .await
                            .unwrap();
                    tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    let request = hyper::Request::builder()
                        .method("POST")
                        .uri(path)
                        .header("Host", "localhost")
                        .header("Authorization", format!("Bearer {token}"))
                        .header("Content-Type", "application/json")
                        .body(http_body_util::Full::new(hyper::body::Bytes::from(
                            serde_json::to_vec(&body).unwrap(),
                        )))
                        .unwrap();
                    let response = sender.send_request(request).await.unwrap();
                    let status = response.status().as_u16();
                    let body = response.into_body().collect().await.unwrap().to_bytes();
                    (status, serde_json::from_slice(&body).unwrap())
                })
                .await
                .expect("customer request timed out")
            })
    }
    fn seal_original(&self, node: usize) {
        self.seal_with_evidence(node, &self.servers[node].log);
    }
    fn seal_with_evidence(&self, node: usize, path: &Path) {
        let output = cli(&["seal", self.operators[node][0].to_str().unwrap()]);
        if !output.status.success() {
            let body: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(body["error"], "unavailable", "{body}");
            let log = fs::read_to_string(path).unwrap();
            assert!(
                log.lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .any(|event| event["operation"] == "seal"
                        && event["state"] == "sealed"
                        && event["local_fallback_durable"] == true),
                "failed shared completion had no durable local seal evidence"
            );
        }
        let status = success(cli(&["status", self.operators[node][0].to_str().unwrap()]));
        assert_eq!(status["state"], "sealed");
    }
    fn target_at(&self, target: usize, leader: usize, command: &str, journal: &Path) -> Process {
        eprintln!("starting target {} {command}", target + 1);
        self.target_reservations.lock().unwrap()[target - self.founding].take();
        let log = self.dir.path().join(format!(
            "{command}-{}-{}.log",
            target + 1,
            pqc_service::identity::now()
        ));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
        cmd.args([
            command,
            self.configs[target].to_str().unwrap(),
            self.operators[leader][2].to_str().unwrap(),
            journal.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(fs::File::create(&log).unwrap());
        if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
            cmd.arg("--insecure-development");
        }
        let mut process = Process {
            child: cmd.spawn().unwrap(),
            log,
        };
        let stdout = process.child.stdout.take().unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(stdout).read_line(&mut line);
            let _ = tx.send((result, line));
        });
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            if let Ok((result, line)) = rx.recv_timeout(Duration::from_millis(100)) {
                result.unwrap();
                let value: Value = serde_json::from_str(&line).unwrap_or_else(|_| {
                    panic!(
                        "target {command} failed: {}; source tail: {:?}",
                        fs::read_to_string(&process.log).unwrap(),
                        self.servers
                            .get(leader)
                            .and_then(|source| fs::read_to_string(&source.log).ok())
                            .unwrap_or_default()
                            .lines()
                            .rev()
                            .take(8)
                            .collect::<Vec<_>>()
                    )
                });
                assert_eq!(
                    value["state"],
                    if command == "learner-service" {
                        "managed_service_running"
                    } else {
                        "quarantined_learner_running"
                    }
                );
                if command == "learner-service" {
                    assert_eq!(value["sealed"], true);
                    assert!(self.values[target]["socket"]
                        .as_str()
                        .map(Path::new)
                        .unwrap()
                        .exists());
                    assert!(self.values[target]["operator_socket"]
                        .as_str()
                        .map(Path::new)
                        .unwrap()
                        .exists());
                }
                assert_eq!(value["serving"], false);
                assert_eq!(value["key_ready"], false);
                #[cfg(target_os = "linux")]
                if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() == Ok("1") {
                    let status = fs::read_to_string(format!("/proc/{}/status", process.child.id()))
                        .expect("running target process status");
                    let field = |text: &str, key: &str| -> u64 {
                        text.lines()
                            .find_map(|line| line.strip_prefix(key))
                            .and_then(|value| value.split_whitespace().next())
                            .unwrap()
                            .parse()
                            .unwrap()
                    };
                    assert!(field(&status, "VmLck:") > 0, "target memory is not locked");
                    assert_eq!(field(&status, "NoNewPrivs:"), 1);
                    assert_eq!(field(&status, "Seccomp:"), 2);
                    let parent = fs::read_to_string("/proc/self/status").unwrap();
                    assert!(
                        field(&status, "Seccomp_filters:") > field(&parent, "Seccomp_filters:"),
                        "target did not install its own execution filter"
                    );
                }
                break;
            }
            assert!(
                process.child.try_wait().unwrap().is_none(),
                "{}",
                fs::read_to_string(&process.log).unwrap()
            );
            assert!(Instant::now() < deadline, "target provisioning timed out");
        }
        process
    }
    fn catch_up(&self, leader: usize) {
        self.catch_up_at(self.founding, leader)
    }
    fn catch_up_at(&self, target: usize, leader: usize) {
        let value = success(cli(&[
            "membership",
            self.operators[leader][0].to_str().unwrap(),
        ]));
        let minimum = value["membership"]["applied_index"].as_u64().unwrap();
        let deadline = Instant::now() + Duration::from_secs(25);
        loop {
            let db = rusqlite::Connection::open_with_flags(
                self.values[target]["database"].as_str().unwrap(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let actual: i64 = db
                .query_row("SELECT applied FROM cluster_state", [], |r| r.get(0))
                .unwrap();
            if u64::try_from(actual).unwrap() >= minimum {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "learner did not receive committed progress"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

#[test]
fn learner_promotion_uses_joint_consensus_and_manual_unseal() {
    for cipher in ["chacha20-poly1305", "aes-256-gcm"] {
        let mut fixture = Fixture::with_members(cipher, false, 5);
        let leader = fixture.unseal();
        let (code, created) =
            fixture.customer(leader, "/v1/keys", json!({"profile_id":"document-signing"}));
        assert_eq!(code, 200, "{created}");
        let key = created["key_id"].as_str().unwrap().to_owned();
        let message = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(
                &json!({"purpose":created["context"],"payload":{"scenario":"learner-promotion"}}),
            )
            .unwrap(),
        );
        let journals: Vec<_> = (4..=5)
            .map(|id| fixture.dir.path().join(format!("promotion-node-{id}")))
            .collect();
        let mut managed = Vec::new();
        for target in 3..5 {
            fixture.admit_at(target, leader);
            let mut restricted =
                fixture.target_at(target, leader, "learner-join", &journals[target - 3]);
            fixture.catch_up_at(target, leader);
            let refused = cli(&[
                "membership-readiness",
                fixture.operators[leader][0].to_str().unwrap(),
                &(target + 1).to_string(),
            ]);
            assert!(!refused.status.success());
            if target == 4 {
                let refused = fixture.change_voters(leader, "promote-learners");
                assert_eq!(refused["state"], "outcome_unknown");
                let unchanged = success(cli(&[
                    "membership",
                    fixture.operators[leader][0].to_str().unwrap(),
                ]));
                assert_eq!(
                    unchanged["membership"]["configuration"]["voters"],
                    json!([1, 2, 3])
                );
                assert_eq!(
                    unchanged["membership"]["configuration"]["learners"],
                    json!([4, 5])
                );
            }
            restricted.terminate();
            let service =
                fixture.target_at(target, leader, "learner-service", &journals[target - 3]);
            fixture.catch_up_at(target, leader);
            managed.push(service);
        }
        assert_eq!(
            fixture.change_voters(leader, "promote-learners")["state"],
            "proposal_accepted"
        );
        for target in 3..5 {
            fixture.catch_up_at(target, leader);
            let status = success(cli(&[
                "status",
                fixture.operators[target][0].to_str().unwrap(),
            ]));
            assert_eq!(status["state"], "sealed");
            assert_eq!(status["cluster"]["key_ready"], false);
        }
        let joint = success(cli(&[
            "membership",
            fixture.operators[leader][0].to_str().unwrap(),
        ]));
        assert_eq!(
            joint["membership"]["configuration"]["voters"],
            json!([1, 2, 3, 4, 5])
        );
        assert_eq!(
            joint["membership"]["configuration"]["voters_outgoing"],
            json!([1, 2, 3])
        );
        managed[0].terminate();
        managed[0] = fixture.target_at(3, leader, "learner-service", &journals[0]);
        fixture.catch_up_at(3, leader);
        assert_eq!(
            fixture.change_voters(leader, "complete-promotion")["state"],
            "proposal_accepted"
        );
        for target in 3..5 {
            fixture.catch_up_at(target, leader);
            for person in 0..3 {
                let share = fixture.dir.path().join(format!("share-{}.txt", person + 1));
                success(cli(&[
                    "unseal",
                    fixture.operators[target][person].to_str().unwrap(),
                    share.to_str().unwrap(),
                ]));
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let status = success(cli(&[
                    "status",
                    fixture.operators[target][0].to_str().unwrap(),
                ]));
                assert_eq!(status["state"], "unsealed");
                assert_eq!(status["cluster"]["faulted"], false);
                if status["cluster"]["key_ready"] == true {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "promoted voter did not publish key readiness: {status}"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        let stable = success(cli(&[
            "membership",
            fixture.operators[leader][0].to_str().unwrap(),
        ]));
        assert_eq!(
            stable["membership"]["configuration"]["voters"],
            json!([1, 2, 3, 4, 5])
        );
        assert_eq!(
            stable["membership"]["configuration"]["voters_outgoing"],
            json!([])
        );
        let (code, signed) = fixture.customer(
            leader,
            &format!("/v1/keys/{key}/sign"),
            json!({"message":message}),
        );
        assert_eq!(code, 200, "{signed}");
        let (code, verified) = fixture.customer(
            leader,
            &format!("/v1/keys/{key}/verify"),
            json!({"message":message,"signature":signed["signature"]}),
        );
        assert_eq!(code, 200, "{verified}");
        assert_eq!(verified["valid"], true);
        for target in 3..5 {
            let (code, _) = fixture.customer(
                target,
                &format!("/v1/keys/{key}/sign"),
                json!({"message":message}),
            );
            assert_eq!(code, 503, "promoted follower served a customer request");
        }
        // The existing automatic transfer chooses a current key-ready voter.
        // The second variant selects node five so node four later restarts
        // through an issuer absent from its original enrollment snapshot.
        if cipher == "aes-256-gcm" {
            fixture.seal_with_evidence(3, &managed[0].log);
        }
        // Seal original followers first and let their old readiness age out,
        // then seal the leader so an unsealed promoted voter must take over.
        for node in (0..3).filter(|node| *node != leader) {
            fixture.seal_original(node);
        }
        std::thread::sleep(Duration::from_millis(2100));
        fixture.seal_original(leader);
        let deadline = Instant::now() + Duration::from_secs(25);
        let promoted_leader = loop {
            let elected = (3..5).find(|node| {
                let out = cli(&["status", fixture.operators[*node][0].to_str().unwrap()]);
                out.status.success()
                    && serde_json::from_slice::<Value>(&out.stdout).is_ok_and(|value| {
                        value["cluster"]["is_leader"] == true
                            && value["cluster"]["key_ready"] == true
                    })
            });
            if let Some(node) = elected {
                break node;
            }
            assert!(
                Instant::now() < deadline,
                "no key-ready promoted leader elected"
            );
            std::thread::sleep(Duration::from_millis(100));
        };
        if cipher == "aes-256-gcm" {
            assert_eq!(promoted_leader, 4);
        }
        success(cli(&[
            "membership",
            fixture.operators[promoted_leader][0].to_str().unwrap(),
        ]));
        let root_pin = fixture.root.summary().unwrap().root_sha384;
        let chain_file = fixture.dir.path().join("promoted-leader-chain.json");
        success(cli(&[
            "membership-chain",
            fixture.operators[promoted_leader][0].to_str().unwrap(),
            &root_pin,
            chain_file.to_str().unwrap(),
        ]));
        assert!(Chain::load(&chain_file, &root_pin)
            .unwrap()
            .verify(&root_pin)
            .is_ok());
        let (code, signed) = fixture.customer(
            promoted_leader,
            &format!("/v1/keys/{key}/sign"),
            json!({"message":message}),
        );
        assert_eq!(code, 200, "{signed}");
        let (code, verified) = fixture.customer(
            promoted_leader,
            &format!("/v1/keys/{key}/verify"),
            json!({"message":message,"signature":signed["signature"]}),
        );
        assert_eq!(code, 200, "{verified}");
        assert_eq!(verified["valid"], true);
        let other = if promoted_leader == 3 { 4 } else { 3 };
        managed[other - 3].terminate();
        managed[other - 3] = fixture.target_at(
            other,
            promoted_leader,
            "learner-service",
            &journals[other - 3],
        );
        fixture.catch_up_at(other, promoted_leader);
        let status = success(cli(&[
            "status",
            fixture.operators[other][0].to_str().unwrap(),
        ]));
        assert_eq!(status["state"], "sealed");
        assert_eq!(status["cluster"]["key_ready"], false);
        for process in &mut managed {
            process.terminate();
        }
    }
}

#[test]
fn learner_cli_provisions_real_rooted_cluster_and_restarts_from_saved_pins() {
    learner_workflow(false);
}

#[test]
fn learner_cli_attaches_configured_audit_and_recovers_receiver_outage() {
    learner_workflow(true);
}

fn learner_workflow(audit: bool) {
    for cipher in ["chacha20-poly1305", "aes-256-gcm"] {
        eprintln!("managed learner fixture: cipher={cipher}, audit={audit}");
        let mut fixture = Fixture::new(cipher, audit);
        let mut leader = fixture.unseal();
        fixture.admit(leader);
        let journal = fixture.dir.path().join("node-4/journal");
        let mut learner = fixture.target(leader, "learner-join", &journal);
        fixture.catch_up(leader);
        let restricted = cli(&[
            "membership-readiness",
            fixture.operators[leader][0].to_str().unwrap(),
            "4",
        ]);
        assert!(
            !restricted.status.success(),
            "restricted worker claimed managed readiness"
        );
        assert!(!Path::new(fixture.values[3]["socket"].as_str().unwrap()).exists());
        assert!(!Path::new(fixture.values[3]["operator_socket"].as_str().unwrap()).exists());
        let pin = fs::read(journal.join("current-pin.json")).unwrap();
        assert_eq!(
            fs::metadata(journal.join("current-pin.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(fs::read(journal.join("context.json")).unwrap().len() < 4096);
        success(cli(&[
            "identity-disable",
            fixture.operators[leader][0].to_str().unwrap(),
            "operator-3",
        ]));
        fixture.catch_up(leader);
        learner.child.kill().unwrap();
        learner.child.wait().unwrap();
        let refused = cli(&[
            "learner-resume",
            fixture.configs[3].to_str().unwrap(),
            fixture.operators[leader][2].to_str().unwrap(),
            journal.to_str().unwrap(),
        ]);
        assert!(!refused.status.success());
        assert_eq!(pin, fs::read(journal.join("current-pin.json")).unwrap());
        // A newly authorized operator can resume the same machine/instance;
        // revoking the previous human does not seal ongoing replication.
        save(&fixture.tokens[2], token(2).as_bytes());
        let mut restarted = fixture.target(leader, "learner-service", &journal);
        fixture.catch_up(leader);
        let readiness = success(cli(&[
            "membership-readiness",
            fixture.operators[leader][0].to_str().unwrap(),
            "4",
        ]));
        assert_eq!(readiness["promotion_authorized"], false);
        assert_eq!(readiness["target_node"], 4);
        assert_eq!(
            readiness["observation"]["request"]["content"]["source_node"],
            json!(leader + 1)
        );
        let nonlearner = cli(&[
            "membership-readiness",
            fixture.operators[leader][0].to_str().unwrap(),
            &(leader + 1).to_string(),
        ]);
        assert!(!nonlearner.status.success());
        assert_eq!(pin, fs::read(journal.join("current-pin.json")).unwrap());
        let status = success(cli(&["status", fixture.operators[3][0].to_str().unwrap()]));
        assert_eq!(status["state"], "sealed");
        assert_eq!(status["cluster"]["key_ready"], false);
        assert_eq!(status["cluster"]["is_leader"], false);
        // These are a valid quorum for the actual unseal key, submitted by
        // distinct, currently authorized operators with matching share indices.
        let shares = pqc_service::shamir::split(&[91; 32], 3, 5).unwrap();
        for person in [0, 1, 3] {
            let share = fixture
                .dir
                .path()
                .join(format!("learner-denied-{person}.txt"));
            save(&share, shares[person].encode().as_bytes());
            let refused = cli(&[
                "unseal",
                fixture.operators[3][person].to_str().unwrap(),
                share.to_str().unwrap(),
            ]);
            assert!(
                !refused.status.success(),
                "learner accepted an unseal share"
            );
        }
        let status = success(cli(&["status", fixture.operators[3][0].to_str().unwrap()]));
        assert_eq!(status["state"], "sealed");
        assert_eq!(status["unseal_progress"], 0);
        assert_eq!(status["cluster"]["key_ready"], false);
        let plan = fs::read(journal.join("service-plan.json")).unwrap();
        // Revoking the human who authorized activation must not terminate the
        // running machine. It must still deny that human's next ceremony.
        success(cli(&[
            "identity-disable",
            fixture.operators[leader][0].to_str().unwrap(),
            "operator-2",
        ]));
        fixture.catch_up(leader);
        let status = success(cli(&["status", fixture.operators[3][0].to_str().unwrap()]));
        assert_eq!(status["state"], "sealed");
        assert!(!status["cluster"]["faulted"].as_bool().unwrap());
        assert!(restarted.child.try_wait().unwrap().is_none());
        restarted.terminate();
        let revoked = cli(&[
            "learner-service",
            fixture.configs[3].to_str().unwrap(),
            fixture.operators[leader][2].to_str().unwrap(),
            journal.to_str().unwrap(),
        ]);
        assert!(!revoked.status.success());
        assert_eq!(fs::read(journal.join("service-plan.json")).unwrap(), plan);
        save(&fixture.tokens[2], token(4).as_bytes());

        let mut retained = 0;
        if audit {
            let statistics = fixture.local_statistics();
            retained = statistics.allocated;
            assert!(
                statistics.allocated > 0,
                "managed learner did not persist local audit events"
            );
            assert!(statistics.pending_events > 0);
            assert_eq!(
                statistics.acknowledged, 0,
                "offline receiver cannot acknowledge events"
            );
            // Omission of either pinned audit subsystem must not silently
            // downgrade this installation to an unaudited service.
            for field in ["local_audit_file", "audit_delivery_file"] {
                let mut wrong = fixture.values[3].clone();
                wrong[field] = Value::Null;
                save(&fixture.configs[3], &serde_json::to_vec(&wrong).unwrap());
                let refused = cli(&[
                    "learner-service",
                    fixture.configs[3].to_str().unwrap(),
                    fixture.operators[leader][2].to_str().unwrap(),
                    journal.to_str().unwrap(),
                ]);
                assert!(!refused.status.success(), "missing {field} was accepted");
                assert!(!Path::new(fixture.values[3]["socket"].as_str().unwrap()).exists());
                assert!(
                    !Path::new(fixture.values[3]["operator_socket"].as_str().unwrap()).exists()
                );
                assert_eq!(fs::read(journal.join("service-plan.json")).unwrap(), plan);
            }
            save(
                &fixture.configs[3],
                &serde_json::to_vec(&fixture.values[3]).unwrap(),
            );
        }

        // A late socket failure must preserve recovery evidence and release
        // both component owners so the exact recorded attempt can resume.
        let socket = Path::new(fixture.values[3]["socket"].as_str().unwrap());
        save(socket, b"reserved application file");
        let refused = cli(&[
            "learner-service",
            fixture.configs[3].to_str().unwrap(),
            fixture.operators[leader][2].to_str().unwrap(),
            journal.to_str().unwrap(),
        ]);
        assert!(!refused.status.success());
        assert_eq!(fs::read(socket).unwrap(), b"reserved application file");
        assert_eq!(fs::read(journal.join("service-plan.json")).unwrap(), plan);
        fs::remove_file(socket).unwrap();
        let mut resumed = fixture.target(leader, "learner-service", &journal);
        fixture.catch_up(leader);
        assert_eq!(fs::read(journal.join("service-plan.json")).unwrap(), plan);
        if audit {
            let mut receiver = fixture.receiver_start();
            fixture.wait_delivery(&mut resumed, &mut receiver, retained);
            let status = success(cli(&["status", fixture.operators[3][0].to_str().unwrap()]));
            assert_eq!(status["state"], "sealed");
            assert_eq!(status["cluster"]["key_ready"], false);
            // A managed learner must survive an actual voting leader change.
            // The next cold activation is authorized by the surviving leader,
            // while retaining the receipt originally issued under the old one.
            leader = fixture.leader();
            let old = success(cli(&[
                "status",
                fixture.operators[leader][0].to_str().unwrap(),
            ]));
            let old_term = old["cluster"]["term"].as_u64().unwrap();
            let stopped = leader;
            eprintln!("stopping source leader {}", stopped + 1);
            fixture.servers[stopped].terminate();
            leader = fixture.leader_excluding(Some(stopped));
            assert_ne!(leader, stopped);
            fixture.catch_up(leader);
            let elected = success(cli(&[
                "status",
                fixture.operators[leader][0].to_str().unwrap(),
            ]));
            assert!(elected["cluster"]["term"].as_u64().unwrap() > old_term);
            assert_eq!(elected["cluster"]["is_leader"], true);
            let readiness = success(cli(&[
                "membership-readiness",
                fixture.operators[leader][0].to_str().unwrap(),
                "4",
            ]));
            assert_eq!(readiness["promotion_authorized"], false);
            assert_eq!(
                readiness["observation"]["request"]["content"]["source_node"],
                json!(leader + 1)
            );
            let follower = success(cli(&["status", fixture.operators[3][0].to_str().unwrap()]));
            assert_eq!(follower["cluster"]["leader_id"], json!(leader + 1));
            assert_eq!(follower["cluster"]["key_ready"], false);
            assert_eq!(follower["state"], "sealed");
            assert!(resumed.child.try_wait().unwrap().is_none());
            assert_eq!(fs::read(journal.join("service-plan.json")).unwrap(), plan);
            resumed.terminate();
            let acknowledged = fixture.local_statistics();
            assert!(acknowledged.acknowledged >= retained);
            assert!(acknowledged.receiver_counter > 0);
            receiver.terminate();
            fixture.assert_archived_local(retained);

            // Both ends reopen their protected checkpoints, including any
            // shutdown tail still pending in the learner's local queue.
            let mut receiver = fixture.receiver_start();
            let mut again = fixture.target(leader, "learner-service", &journal);
            let denied = cli(&["status", fixture.operators[3][1].to_str().unwrap()]);
            assert!(!denied.status.success());
            let next_sequence = acknowledged.allocated.checked_add(1).unwrap();
            fixture.wait_delivery(&mut again, &mut receiver, next_sequence);
            again.terminate();
            let final_source = fixture.local_statistics();
            assert!(final_source.acknowledged >= next_sequence);
            receiver.terminate();
            fixture.assert_archived_local(next_sequence);
            assert_eq!(fs::read(journal.join("service-plan.json")).unwrap(), plan);
        } else {
            resumed.terminate();
        }
    }
}

#[test]
fn voter_removal_reconciles_self_removal_with_an_offline_member() {
    for cipher in ["chacha20-poly1305", "aes-256-gcm"] {
        let mut fixture = Fixture::with_roster(cipher, false, 5, 5);
        let leader = fixture.unseal();
        let (code, created) =
            fixture.customer(leader, "/v1/keys", json!({"profile_id":"document-signing"}));
        assert_eq!(code, 200, "{created}");
        let key = created["key_id"].as_str().unwrap();
        let offline = (0..5).find(|n| *n != leader).unwrap();
        fixture.servers[offline].terminate();
        let survivors: Vec<_> = (0..5).filter(|n| *n != leader && *n != offline).collect();
        let mut removed = vec![leader + 1, offline + 1];
        removed.sort_unstable();
        fixture.commit_membership(
            leader,
            "membership-voter-removal-prepare",
            &removed,
            &survivors,
        );
        // The outgoing leader remains part of the joint old majority until exit.
        fixture.commit_membership(
            leader,
            "membership-removal-complete-prepare",
            &[],
            &survivors,
        );
        let deadline = Instant::now() + Duration::from_secs(40);
        let elected = loop {
            let found = survivors.iter().copied().find(|node| {
                let out = cli(&["status", fixture.operators[*node][0].to_str().unwrap()]);
                out.status.success()
                    && serde_json::from_slice::<Value>(&out.stdout).is_ok_and(|v| {
                        v["cluster"]["is_leader"] == true && v["cluster"]["key_ready"] == true
                    })
            });
            if let Some(node) = found {
                break node;
            }
            assert!(
                Instant::now() < deadline,
                "surviving majority did not elect a ready leader"
            );
        };
        let membership = success(cli(&[
            "membership",
            fixture.operators[elected][0].to_str().unwrap(),
        ]));
        assert_eq!(
            membership["membership"]["configuration"]["voters"],
            json!(survivors.iter().map(|n| n + 1).collect::<Vec<_>>())
        );
        assert_eq!(
            membership["membership"]["configuration"]["voters_outgoing"],
            json!([])
        );
        let message = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(
                &json!({"purpose":created["context"],"payload":{"scenario":"member-removal"}}),
            )
            .unwrap(),
        );
        let (code, signed) = fixture.customer(
            elected,
            &format!("/v1/keys/{key}/sign"),
            json!({"message":message}),
        );
        assert_eq!(code, 200, "{signed}");
        let (code, verified) = fixture.customer(
            elected,
            &format!("/v1/keys/{key}/verify"),
            json!({"message":message,"signature":signed["signature"]}),
        );
        assert_eq!(code, 200, "{verified}");
    }
}

#[test]
fn offline_learner_removal_needs_no_target_response() {
    for cipher in ["chacha20-poly1305", "aes-256-gcm"] {
        let mut fixture = Fixture::new(cipher, false);
        let leader = fixture.unseal();
        fixture.admit(leader);
        let journal = fixture.dir.path().join("removed-learner");
        let mut provisioned = fixture.target(leader, "learner-join", &journal);
        fixture.catch_up(leader);
        provisioned.terminate();
        let mut target = fixture.target(leader, "learner-service", &journal);
        fixture.catch_up(leader);
        target.terminate();
        fixture.commit_membership(
            leader,
            "membership-learner-removal-prepare",
            &[4],
            &[leader],
        );
        let state = success(cli(&[
            "membership",
            fixture.operators[leader][0].to_str().unwrap(),
        ]));
        assert_eq!(
            state["membership"]["configuration"]["voters"],
            json!([1, 2, 3])
        );
        assert_eq!(state["membership"]["configuration"]["learners"], json!([]));
        let (code, created) =
            fixture.customer(leader, "/v1/keys", json!({"profile_id":"document-signing"}));
        assert_eq!(code, 200, "{created}");
        assert!(
            journal.exists(),
            "removal discarded the learner's retained evidence"
        );
    }
}

#[test]
fn lost_voter_replacement_preserves_keys_and_manual_unseal() {
    for cipher in ["chacha20-poly1305", "aes-256-gcm"] {
        replacement_workflow(cipher, false);
    }
}

#[test]
fn shared_audit_survives_replacement_and_storage_rotation() {
    for cipher in ["chacha20-poly1305", "aes-256-gcm"] {
        replacement_workflow(cipher, true);
    }
}

fn replacement_workflow(cipher: &str, shared_audit: bool) {
    // The independent archive explicitly approves the new producer. Cluster
    // membership cannot silently grant external receiver or delivery rights.
    let mut fixture = if shared_audit {
        Fixture::with_roster_and_shared_signers(cipher, true, 4, 3, true)
    } else {
        Fixture::new(cipher, false)
    };
    let leader = fixture.unseal();
    let (code, created) =
        fixture.customer(leader, "/v1/keys", json!({"profile_id":"document-signing"}));
    assert_eq!(code, 200, "{created}");
    let old = (0..3).find(|n| *n != leader).unwrap();
    fixture.servers[old].terminate();
    fixture.admit(leader);
    let journal = fixture.dir.path().join("replacement-learner");
    let mut provisioned = fixture.target(leader, "learner-join", &journal);
    fixture.catch_up(leader);
    provisioned.terminate();
    let _target = fixture.target(leader, "learner-service", &journal);
    fixture.catch_up(leader);
    fixture.commit_membership(
        leader,
        "membership-replacement-prepare",
        &[old + 1, 4],
        &[leader],
    );
    fixture.commit_membership(
        leader,
        "membership-replacement-complete-prepare",
        &[],
        &[leader],
    );
    let status = success(cli(&["status", fixture.operators[3][0].to_str().unwrap()]));
    assert_eq!(status["state"], "sealed");
    assert_eq!(status["cluster"]["key_ready"], false);
    for person in 0..3 {
        let share = fixture.dir.path().join(format!("share-{}.txt", person + 1));
        success(cli(&[
            "unseal",
            fixture.operators[3][person].to_str().unwrap(),
            share.to_str().unwrap(),
        ]));
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = success(cli(&["status", fixture.operators[3][0].to_str().unwrap()]));
        assert_eq!(status["state"], "unsealed");
        if status["cluster"]["key_ready"] == true {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "replacement key readiness timed out"
        );
    }
    // The removed voter must not participate in maintenance or receive a
    // prepared key. Availability distribution uses only the current roster.
    let refused = cli(&[
        "rotate-storage-start",
        fixture.operators[leader][0].to_str().unwrap(),
        "availability",
        &(old + 1).to_string(),
    ]);
    assert!(
        !refused.status.success(),
        "rotation accepted a removed recipient"
    );
    let members: Vec<_> = (0..4).filter(|n| *n != old).collect();
    let targets: Vec<_> = members
        .iter()
        .filter(|n| **n != leader)
        .map(|n| (n + 1).to_string())
        .collect();
    let mut args = vec![
        "rotate-storage-start",
        fixture.operators[leader][0].to_str().unwrap(),
        "availability",
    ];
    args.extend(targets.iter().map(String::as_str));
    let started = success(cli(&args));
    assert_eq!(
        started["maintenance"]["intent"]["members"],
        json!(members.iter().map(|n| n + 1).collect::<Vec<_>>())
    );
    assert_eq!(
        started["maintenance"]["intent"]["target_nodes"],
        json!(targets
            .iter()
            .map(|n| n.parse::<u64>().unwrap())
            .collect::<Vec<_>>())
    );
    let session = started["maintenance"]["session_id"].as_str().unwrap();
    let intent = started["maintenance"]["intent_sha384"].as_str().unwrap();
    let saved = fixture.dir.path().join("replacement-rotation.json");
    save(&saved, &serde_json::to_vec(&started).unwrap());
    for person in 0..3 {
        let share = fixture.dir.path().join(format!("share-{}.txt", person + 1));
        success(cli(&[
            "maintenance-share",
            fixture.operators[leader][person].to_str().unwrap(),
            session,
            intent,
            "current",
            share.to_str().unwrap(),
        ]));
    }
    let committed = success(cli(&[
        "maintenance-commit",
        fixture.operators[leader][0].to_str().unwrap(),
        session,
        intent,
    ]));
    assert_eq!(committed["maintenance_result"]["excluded_nodes"], json!([]));
    let deadline = Instant::now() + Duration::from_secs(40);
    for node in &members {
        loop {
            let status = success(cli(&[
                "status",
                fixture.operators[*node][0].to_str().unwrap(),
            ]));
            if status["storage_key_version"] == 2 && status["cluster"]["key_ready"] == true {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "current member did not adopt rotated storage keys: {status}"
            );
        }
    }
    for node in (0..3).filter(|n| *n != old && *n != leader) {
        fixture.seal_original(node);
    }
    std::thread::sleep(Duration::from_millis(2100));
    fixture.seal_original(leader);
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let status = success(cli(&["status", fixture.operators[3][0].to_str().unwrap()]));
        if status["cluster"]["is_leader"] == true && status["cluster"]["key_ready"] == true {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "replacement did not become a ready leader: {status}"
        );
    }
    let outcome = success(cli(&[
        "maintenance-outcome",
        fixture.operators[3][0].to_str().unwrap(),
        saved.to_str().unwrap(),
    ]));
    assert_eq!(outcome["outcome"], "committed");
    assert_eq!(outcome["receipt"]["intent_sha384"], intent);
    let key = created["key_id"].as_str().unwrap();
    let message = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        serde_json::to_vec(
            &json!({"purpose":created["context"],"payload":{"scenario":"lost-voter-replacement"}}),
        )
        .unwrap(),
    );
    let (code, signed) = fixture.customer(
        3,
        &format!("/v1/keys/{key}/sign"),
        json!({"message":message}),
    );
    assert_eq!(code, 200, "{signed}");
    let (code, verified) = fixture.customer(
        3,
        &format!("/v1/keys/{key}/verify"),
        json!({"message":message,"signature":signed["signature"]}),
    );
    assert_eq!(code, 200, "{verified}");
    assert_eq!(verified["valid"], true);
    if shared_audit {
        let status = success(cli(&[
            "audit-status",
            fixture.operators[3][0].to_str().unwrap(),
        ]));
        let boundary = status["outbox"]["allocated_sequence"].as_u64().unwrap();
        assert!(boundary > 0);
        assert_eq!(
            status["outbox"]["acknowledged_sequence"], 0,
            "offline receiver manufactured delivery"
        );
        let mut receiver = fixture.receiver_start();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let status = success(cli(&[
                "audit-status",
                fixture.operators[3][0].to_str().unwrap(),
            ]));
            if status["outbox"]["acknowledged_sequence"].as_u64().unwrap() >= boundary {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "replacement failed to publish retained shared history: {status}"
            );
        }
        receiver.terminate();
        fixture.archive_statistics(); // Authenticate the complete stopped archive first.
        let db = rusqlite::Connection::open_with_flags(
            fixture.dir.path().join("receiver.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let mut query = db.prepare("SELECT first_request FROM received WHERE stream='replicated' AND sequence<=?1 ORDER BY sequence").unwrap();
        let rows = query
            .query_map([boundary as i64], |row| row.get::<_, String>(0))
            .unwrap();
        let requests: Vec<_> = rows
            .map(|row| {
                pqc_service::audit_delivery::DeliveryRequest::parse(row.unwrap().as_bytes())
                    .unwrap()
            })
            .collect();
        assert_eq!(requests.len() as u64, boundary);
        assert!(requests.iter().all(|r| r.proof.node_id == 4));
        assert!(
            requests.iter().any(|r| r.envelope.header.node_id != 4),
            "new leader did not forward older origins"
        );
        assert!(
            requests.iter().any(|r| r.envelope.header.node_id == 4),
            "new leader's shared events were not archived"
        );
    }
}
