use super::*;
use crate::cluster::key_preparation as protocol;
use crate::{
    envelope::StorageCipher,
    key_lifecycle::{
        Distribution, Intent, Operation, PreparationAction, PreparationObservation,
        PreparationPhase,
    },
};
use zeroize::Zeroizing;

struct Fixture {
    cluster: TestCluster,
    leader: usize,
    target: usize,
    prepared: crate::store::PreparedMaintenance,
    payload: Zeroizing<[u8; crate::hierarchy::TRANSFER_BYTES]>,
}
impl Fixture {
    fn capture(
        &self,
        identity: &crate::integrity::Identity,
        target: u64,
    ) -> Result<crate::cluster::peer_authority::Capture> {
        self.cluster
            .nodes
            .iter()
            .find(|node| node.integrity.node_id() == identity.node_id())
            .ok_or("test source unavailable")?
            .peer_rpc_capture(target)
    }
    fn begin(
        &self,
        identity: &crate::integrity::Identity,
        target: u64,
        intent: &Intent,
    ) -> Result<Vec<u8>> {
        protocol::begin(identity, &self.capture(identity, target)?, intent)
    }
    fn request(
        &self,
        identity: &crate::integrity::Identity,
        target: u64,
        intent: &Intent,
        begin: &[u8],
        challenge: &[u8],
        payload: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        protocol::request(
            identity,
            &self.capture(identity, target)?,
            intent,
            begin,
            challenge,
            payload,
        )
    }
    fn verify_response(
        &self,
        identity: &crate::integrity::Identity,
        target: u64,
        intent: &Intent,
        context: &[u8],
        request: &[u8],
        response: &[u8],
    ) -> Result<protocol::Observation> {
        protocol::verify_response(
            &self.capture(identity, target)?,
            target,
            intent,
            context,
            request,
            response,
        )
    }
    fn control_request(
        &self,
        identity: &crate::integrity::Identity,
        target: u64,
        intent: &Intent,
        action: PreparationAction,
    ) -> Result<Vec<u8>> {
        protocol::control::request(identity, &self.capture(identity, target)?, intent, action)
    }
    fn verify_control_response(
        &self,
        identity: &crate::integrity::Identity,
        target: u64,
        request: &[u8],
        response: &[u8],
    ) -> Result<PreparationObservation> {
        protocol::control::verify_response(
            &self.capture(identity, target)?,
            target,
            request,
            response,
        )
    }
    fn new(cipher: StorageCipher) -> Self {
        Self::from_cluster(TestCluster::with_cipher(cipher))
    }
    fn from_cluster(cluster: TestCluster) -> Self {
        let initial = cluster.leader(&[]);
        cluster.stores[initial]
            .prepare_unseal(Box::new(Zeroizing::new([27; 32])), true)
            .unwrap();
        cluster.stores[initial].activate().unwrap();
        for i in 0..3 {
            cluster.sync(i);
            if i != initial {
                cluster.stores[i]
                    .prepare_unseal(Box::new(Zeroizing::new([27; 32])), false)
                    .unwrap();
                cluster.stores[i].activate().unwrap();
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cluster.nodes.iter().all(|n| n.status().key_ready) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let leader = cluster.leader(&[]);
        let target = (leader + 1) % 3;
        cluster.stores[leader]
            .verify_current_unseal(&[27; 32])
            .unwrap();
        let mut prepared = cluster.stores[leader]
            .prepare_maintenance(
                Operation::RotateStorage,
                &"a".repeat(32),
                "b".repeat(96),
                Duration::from_secs(600),
            )
            .unwrap();
        prepared.intent.distribution = Distribution::Availability;
        prepared.intent.target_nodes = vec![cluster.configs[target].node_id];
        prepared.intent_sha384 = prepared.intent.digest().unwrap();
        let payload = prepared.test_transfer_bytes().unwrap();
        Self {
            cluster,
            leader,
            target,
            prepared,
            payload,
        }
    }
    fn intent(&self) -> &Intent {
        &self.prepared.intent
    }
    fn endpoint(&self) -> &Arc<protocol::Endpoint> {
        &self.cluster.nodes[self.target].key_preparation
    }
    fn reopen_target(&self) {
        self.cluster.stores[self.target]
            .prepare_unseal(Box::new(Zeroizing::new([27; 32])), false)
            .unwrap();
        self.cluster.stores[self.target].activate().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !self.cluster.nodes[self.target].status().key_ready {
            assert!(
                Instant::now() < deadline,
                "target readiness did not refresh"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn wire(&self, intent: &Intent, payload: &[u8]) -> Result<protocol::Observation> {
        let config = &self.cluster.configs[self.leader];
        let peer = &config.peers[self.target];
        let tls = transport::Tls::load(config)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(15),
                transport::key_preparation_call(
                    &tls,
                    &self.cluster.identities[self.leader],
                    intent,
                    payload,
                    &self.capture(&self.cluster.identities[self.leader], peer.id)?,
                ),
            )
            .await
            .map_err(|_| "test preparation timeout")?
        })
    }
    fn control(&self, action: PreparationAction) -> Result<PreparationObservation> {
        self.control_from(self.leader, action)
    }
    fn control_from(
        &self,
        source: usize,
        action: PreparationAction,
    ) -> Result<PreparationObservation> {
        let config = &self.cluster.configs[source];
        let tls = transport::Tls::load(config)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(12),
                    transport::key_control_call(
                        &tls,
                        &self.cluster.identities[source],
                        self.intent(),
                        action,
                        &self.capture(
                            &self.cluster.identities[source],
                            config.peers[self.target].id,
                        )?,
                    ),
                )
                .await
                .map_err(|_| "test control timeout")?
            })
    }
    fn exchange(&self) -> (Vec<u8>, protocol::Exchange, Vec<u8>, Vec<u8>) {
        let identity = &self.cluster.identities[self.leader];
        let target = self.cluster.configs[self.target].node_id;
        let begin = self.begin(identity, target, self.intent()).unwrap();
        let (challenge, exchange) = self
            .endpoint()
            .challenge(identity.node_id(), &begin)
            .unwrap();
        let (request, context) = self
            .request(
                identity,
                target,
                self.intent(),
                &begin,
                &challenge,
                self.payload.as_slice(),
            )
            .unwrap();
        (begin, exchange, request, context)
    }
}

fn historical_model_apply(
    fixture: &Fixture,
    model: &rusqlite::Connection,
    identities: &[Arc<crate::integrity::Identity>],
    action: membership::planning::Action,
) {
    let pin = &fixture.cluster.configs[fixture.target]
        .authority
        .as_ref()
        .unwrap()
        .root_sha384;
    model.execute_batch("BEGIN IMMEDIATE").unwrap();
    let input = authority::application::tests::input(model, pin, identities, action);
    let packet = authority::application::Prepared::prepare_in_model(
        model,
        pin,
        &fixture.cluster.identities[fixture.leader],
        input,
    )
    .unwrap();
    authority::application::Prepared::apply_committed_in(model, pin, &packet.entry().unwrap())
        .unwrap();
    model.execute_batch("COMMIT").unwrap();
}
fn historical_model_copy(source: &rusqlite::Connection) -> rusqlite::Connection {
    let mut target = rusqlite::Connection::open_in_memory().unwrap();
    rusqlite::backup::Backup::new(source, &mut target)
        .unwrap()
        .run_to_completion(128, Duration::ZERO, None)
        .unwrap();
    target
}
fn historical_model_authority(
    fixture: &Fixture,
    model: &rusqlite::Connection,
) -> (
    tokio::sync::watch::Sender<Option<Arc<peer_authority::View>>>,
    peer_authority::Handle,
) {
    let mut config = fixture.cluster.configs[fixture.target].clone();
    let manifest = fixture.cluster.nodes[fixture.target].manifest().to_string();
    model.execute_batch("BEGIN DEFERRED").unwrap();
    let checked = authority::runtime::Expected::new(&config)
        .persisted(
            model,
            fixture.cluster.identities[fixture.target].verifier(),
            None,
        )
        .unwrap();
    config.peers = authority::view::Current::load(model)
        .unwrap()
        .unwrap()
        .peers();
    let configuration = membership::Applied::load(model)
        .unwrap()
        .configuration()
        .clone();
    let shared_binding =
        peer_authority::application_binding(model, &config, &manifest, &checked.trust).unwrap();
    let view = Arc::new(peer_authority::View {
        config,
        manifest,
        trust: checked.trust,
        configuration,
        binding: crate::identity::fingerprint(shared_binding.as_bytes()),
        shared_binding,
    });
    model.execute_batch("COMMIT").unwrap();
    let publisher = tokio::sync::watch::channel(Some(view)).0;
    let handle = peer_authority::Handle::new(&publisher);
    (publisher, handle)
}

#[test]
fn key_preparation_historical_receipt_and_candidate_survive_authenticated_membership_change() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut fixture = Fixture::from_cluster(TestCluster::with_root(3, cipher));
        fixture
            .cluster
            .insert(fixture.leader, "historical-member-key")
            .unwrap();
        fixture.cluster.stores[fixture.leader]
            .prepare_required_targets(&mut fixture.prepared, &[27; 32], "test", || true)
            .unwrap();
        fixture.cluster.stores[fixture.leader]
            .commit_maintenance(&mut fixture.prepared, &[27; 32], None, "test", || true)
            .unwrap();
        let target = &fixture.cluster.stores[fixture.target];
        assert_eq!(target.storage_key_version(), 1);
        assert!(target.pending_key_preparation().is_some());
        let source = rusqlite::Connection::open(
            fixture.cluster.configs[fixture.target]
                .directory
                .join("state.sqlite"),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if crate::hierarchy::Policy::read(&source)
                .unwrap()
                .is_some_and(|policy| policy.generation == 2)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "committed hierarchy did not reach target"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        source.execute_batch("BEGIN DEFERRED").unwrap();
        let model = historical_model_copy(&source);
        source.execute_batch("ROLLBACK").unwrap();
        let joining = crate::integrity::Identity::test_cluster_explicit(
            fixture.cluster.identities[fixture.leader].scope(),
            &[4],
        )
        .remove(0);
        let mut identities = fixture.cluster.identities.clone();
        identities.push(joining.clone());
        historical_model_apply(
            &fixture,
            &model,
            &identities,
            membership::planning::Action::AdmitLearner { node_id: 4 },
        );
        let (_learner_owner, learner) = historical_model_authority(&fixture, &model);
        assert!(learner.capture(4).is_err());
        let removed = historical_model_copy(&model);
        let mut kept_voters = vec![
            fixture.cluster.configs[fixture.leader].node_id,
            fixture.cluster.configs[fixture.target].node_id,
            4,
        ];
        kept_voters.sort_unstable();
        historical_model_apply(
            &fixture,
            &model,
            &identities,
            membership::planning::Action::EnterJoint {
                voters: kept_voters,
            },
        );
        historical_model_apply(
            &fixture,
            &model,
            &identities,
            membership::planning::Action::LeaveJoint {},
        );
        let other = (0..3)
            .find(|i| *i != fixture.leader && *i != fixture.target)
            .unwrap();
        let mut removed_voters = vec![
            fixture.cluster.configs[fixture.leader].node_id,
            fixture.cluster.configs[other].node_id,
            4,
        ];
        removed_voters.sort_unstable();
        historical_model_apply(
            &fixture,
            &removed,
            &identities,
            membership::planning::Action::EnterJoint {
                voters: removed_voters,
            },
        );
        historical_model_apply(
            &fixture,
            &removed,
            &identities,
            membership::planning::Action::LeaveJoint {},
        );
        let (_removed_owner, removed_authority) = historical_model_authority(&fixture, &removed);
        assert!(
            removed_authority.capture(4).is_err(),
            "removed local member authorized adoption"
        );
        assert!(target.pending_key_preparation().is_some());
        let (_owner, current) = historical_model_authority(&fixture, &model);
        let capture = current.capture(4).unwrap();
        assert!(!fixture.intent().members.contains(&4));
        assert!(capture.require_intent(fixture.intent()).is_err());
        capture.require_control_intent(fixture.intent()).unwrap();
        let proof = joining
            .sign_current_with(
                &capture.view.trust,
                crate::integrity::Purpose::KeyPreparationControl,
                fixture.intent().current_generation,
                b"historical-observation",
            )
            .unwrap();
        assert!(fixture.cluster.identities[fixture.target]
            .verify_current(
                crate::integrity::Purpose::KeyPreparationControl,
                fixture.intent().current_generation,
                b"historical-observation",
                &proof
            )
            .is_err());
        capture
            .verify(
                crate::integrity::Purpose::KeyPreparationControl,
                fixture.intent().current_generation,
                b"historical-observation",
                &proof,
            )
            .unwrap();
        let old = fixture
            .capture(
                &fixture.cluster.identities[fixture.target],
                fixture.cluster.configs[fixture.leader].node_id,
            )
            .unwrap();
        model.execute_batch("BEGIN DEFERRED").unwrap();
        assert!(target
            .test_historical_commit_model(&model, &old, fixture.intent())
            .is_err());
        let mut changed = fixture.intent().clone();
        changed.proposed_keyring_commitment = "e".repeat(96);
        assert!(target
            .test_historical_commit_model(&model, &capture, &changed)
            .unwrap()
            .is_none());
        let receipt = target
            .test_historical_commit_model(&model, &capture, fixture.intent())
            .unwrap()
            .unwrap();
        assert_eq!(receipt.generation, 2);
        assert_eq!(target.test_adopt_committed_model(&model, &capture), Some(2));
        assert!(target.pending_key_preparation().is_none());
        assert_eq!(
            target.storage_key_version(),
            1,
            "model test installed keys in a live service"
        );
        model.execute_batch("ROLLBACK").unwrap();
    }
}

#[test]
fn key_preparation_historical_unknown_intent_does_not_retire_a_live_candidate() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    fixture
        .wire(fixture.intent(), fixture.payload.as_slice())
        .unwrap();
    let original = fixture.endpoint().test_pending().unwrap();
    let identity = &fixture.cluster.identities[fixture.leader];
    let target = fixture.cluster.configs[fixture.target].node_id;
    let mut historical = fixture.intent().clone();
    historical.machine_authority_sha384 = "f".repeat(96);
    let request = fixture
        .control_request(identity, target, &historical, PreparationAction::Cancel)
        .unwrap();
    let response = fixture
        .endpoint()
        .control(identity.node_id(), &request)
        .unwrap();
    let observed = fixture
        .verify_control_response(identity, target, &request, &response)
        .unwrap();
    assert_eq!(observed.phase, PreparationPhase::Unknown);
    assert!(!observed.committed);
    assert_eq!(fixture.endpoint().test_pending(), Some(original));
    assert_eq!(
        fixture.control(PreparationAction::Status).unwrap().phase,
        PreparationPhase::Prepared
    );
    historical.database_id = "a".repeat(32);
    let request = fixture
        .control_request(identity, target, &historical, PreparationAction::Status)
        .unwrap();
    assert!(fixture
        .endpoint()
        .control(identity.node_id(), &request)
        .is_err());
    historical.scope = "different-scope".into();
    let request = fixture
        .control_request(identity, target, &historical, PreparationAction::Status)
        .unwrap();
    assert!(fixture
        .endpoint()
        .control(identity.node_id(), &request)
        .is_err());
}

#[test]
fn key_preparation_transcript_refuses_mixed_committed_authority() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let identity = &fixture.cluster.identities[fixture.leader];
    let target = fixture.cluster.configs[fixture.target].node_id;
    let source = fixture.capture(identity, target).unwrap();
    // Same permitted keys/roles/intent, but a peer claims a different authority
    // digest. This test-only view never publishes to a live service.
    let original = &source.view;
    let changed = Arc::new(crate::cluster::peer_authority::View {
        config: original.config.clone(),
        manifest: original.manifest.clone(),
        trust: original.trust.clone(),
        configuration: original.configuration.clone(),
        binding: "e".repeat(96),
        shared_binding: "f".repeat(96),
    });
    let publisher = tokio::sync::watch::channel(Some(changed)).0;
    let forged = crate::cluster::peer_authority::Handle::new(&publisher)
        .capture(target)
        .unwrap();
    let wrong = protocol::begin(identity, &forged, fixture.intent()).unwrap();
    assert!(fixture
        .endpoint()
        .challenge(identity.node_id(), &wrong)
        .is_err());
    let wrong_control = protocol::control::request(
        identity,
        &forged,
        fixture.intent(),
        PreparationAction::Status,
    )
    .unwrap();
    assert!(fixture
        .endpoint()
        .control(identity.node_id(), &wrong_control)
        .is_err());
    let begin = protocol::begin(identity, &source, fixture.intent()).unwrap();
    let (challenge, exchange) = fixture
        .endpoint()
        .challenge(identity.node_id(), &begin)
        .unwrap();
    assert!(protocol::request(
        identity,
        &forged,
        fixture.intent(),
        &begin,
        &challenge,
        fixture.payload.as_slice()
    )
    .is_err());
    let (request, context) = protocol::request(
        identity,
        &source,
        fixture.intent(),
        &begin,
        &challenge,
        fixture.payload.as_slice(),
    )
    .unwrap();
    let response = fixture.endpoint().finish(exchange, &request).unwrap();
    protocol::verify_response(
        &source,
        target,
        fixture.intent(),
        &context,
        &request,
        &response,
    )
    .unwrap();
    assert!(protocol::verify_response(
        &forged,
        target,
        fixture.intent(),
        &context,
        &request,
        &response
    )
    .is_err());
    let control = protocol::control::request(
        identity,
        &source,
        fixture.intent(),
        PreparationAction::Status,
    )
    .unwrap();
    let response = fixture
        .endpoint()
        .control(identity.node_id(), &control)
        .unwrap();
    protocol::control::verify_response(&source, target, &control, &response).unwrap();
    assert!(protocol::control::verify_response(&forged, target, &control, &response).is_err());
}

#[test]
fn key_preparation_rooted_transcript_prepares_and_adopts_with_both_ciphers() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut fixture = Fixture::from_cluster(TestCluster::with_root(3, cipher));
        fixture.cluster.stores[fixture.leader]
            .prepare_required_targets(&mut fixture.prepared, &[27; 32], "test", || true)
            .unwrap();
        fixture.cluster.stores[fixture.leader]
            .commit_maintenance(&mut fixture.prepared, &[27; 32], None, "test", || true)
            .unwrap();
        fixture.cluster.sync(fixture.target);
        fixture.cluster.stores[fixture.target]
            .sync_cluster_state()
            .unwrap();
        assert!(fixture.cluster.stores[fixture.target].is_available());
        assert_eq!(
            fixture.cluster.stores[fixture.target].storage_key_version(),
            2
        );
        assert!(
            fixture
                .control(PreparationAction::Status)
                .unwrap()
                .committed
        );
    }
}

#[test]
fn key_preparation_real_tls_is_staging_only_and_retries_never_extend_expiry() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let fixture = Fixture::new(cipher);
        fixture
            .cluster
            .insert(fixture.leader, "before-preparation")
            .unwrap();
        fixture.cluster.sync(fixture.target);
        let original = fixture.cluster.stores[fixture.target]
            .load("test", "before-preparation")
            .unwrap()
            .secret;
        let observed = fixture
            .wire(fixture.intent(), fixture.payload.as_slice())
            .unwrap();
        assert!(observed.phase == protocol::Phase::Prepared);
        let expiry = observed.expires_at.unwrap();
        assert_eq!(
            fixture.cluster.stores[fixture.target].storage_key_version(),
            1
        );
        assert_eq!(
            fixture.cluster.nodes[fixture.target]
                .key_version
                .load(Ordering::Acquire),
            1
        );
        assert!(
            fixture.cluster.stores[fixture.target]
                .load("test", "before-preparation")
                .unwrap()
                .secret
                .as_slice()
                == original.as_slice()
        );
        assert!(fixture.cluster.stores[fixture.target].is_available());
        let repeated = fixture
            .wire(fixture.intent(), fixture.payload.as_slice())
            .unwrap();
        assert!(repeated.phase == protocol::Phase::Prepared);
        assert_eq!(repeated.expires_at, Some(expiry));
        let mut conflict = fixture.intent().clone();
        conflict.session_id = "c".repeat(32);
        assert!(
            fixture
                .wire(&conflict, fixture.payload.as_slice())
                .unwrap()
                .phase
                == protocol::Phase::Declined
        );
        assert_eq!(
            fixture.cluster.stores[fixture.target]
                .pending_key_preparation()
                .unwrap()
                .0,
            fixture.prepared.intent_sha384
        );
        fixture.cluster.stores[fixture.target].expire_key_preparation_for_test();
        fixture.endpoint().test_cleanup();
        assert!(fixture.cluster.stores[fixture.target]
            .pending_key_preparation()
            .is_none());
        assert!(
            fixture
                .wire(fixture.intent(), fixture.payload.as_slice())
                .unwrap()
                .phase
                == protocol::Phase::Declined
        );
        assert!(fixture.cluster.stores[fixture.target]
            .pending_key_preparation()
            .is_none());
        assert!(
            fixture
                .wire(&conflict, fixture.payload.as_slice())
                .unwrap()
                .phase
                == protocol::Phase::Prepared
        );
        fixture.cluster.stores[fixture.target].begin_seal();
        assert!(fixture.cluster.stores[fixture.target]
            .pending_key_preparation()
            .is_none());
        fixture.cluster.stores[fixture.target].finish_seal();
        assert_eq!(fixture.cluster.stores[fixture.target].state(), "sealed");
    }
}

#[test]
fn key_preparation_rejects_replayed_challenges_wrong_purpose_and_modified_purpose_keys() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let identity = &fixture.cluster.identities[fixture.leader];
    let target = fixture.cluster.configs[fixture.target].node_id;
    let (begin, exchange, request, context) = fixture.exchange();
    let (_challenge, another) = fixture
        .endpoint()
        .challenge(identity.node_id(), &begin)
        .unwrap();
    assert!(fixture.endpoint().finish(another, &request).is_err());
    let mut wrong: serde_json::Value = serde_json::from_slice(&begin).unwrap();
    wrong["proof"]["purpose"] = "audit-intent".into();
    assert!(fixture
        .endpoint()
        .challenge(identity.node_id(), &serde_json::to_vec(&wrong).unwrap())
        .is_err());
    let response = fixture.endpoint().finish(exchange, &request).unwrap();
    assert!(
        fixture
            .verify_response(
                identity,
                target,
                fixture.intent(),
                &context,
                &request,
                &response
            )
            .unwrap()
            .phase
            == protocol::Phase::Prepared
    );
    let mut changed: serde_json::Value = serde_json::from_slice(&response).unwrap();
    changed["observation"]["expires_at"] = 1.into();
    assert!(fixture
        .verify_response(
            identity,
            target,
            fixture.intent(),
            &context,
            &request,
            &serde_json::to_vec(&changed).unwrap()
        )
        .is_err());
    fixture.cluster.stores[fixture.target].begin_seal();
    fixture.cluster.stores[fixture.target].finish_seal();
    fixture.reopen_target();
    for offset in [38, 70, 102] {
        let mut payload = Zeroizing::new(*fixture.payload);
        payload[offset] ^= 1;
        assert!(
            fixture
                .wire(fixture.intent(), payload.as_slice())
                .unwrap()
                .phase
                == protocol::Phase::Declined
        );
        assert!(fixture.endpoint().test_pending().is_none());
        assert_eq!(
            fixture.cluster.stores[fixture.target].storage_key_version(),
            1
        );
    }
}

#[test]
fn key_preparation_cannot_cross_a_seal_reopen_or_authorize_recovery_distribution() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let identity = &fixture.cluster.identities[fixture.leader];
    let target = fixture.cluster.configs[fixture.target].node_id;
    let (begin, exchange, request, context) = fixture.exchange();
    assert!(exchange.test_secret_present());
    fixture.cluster.stores[fixture.target].begin_seal();
    fixture.cluster.stores[fixture.target].finish_seal();
    assert!(!exchange.test_secret_present());
    assert!(fixture
        .endpoint()
        .challenge(identity.node_id(), &begin)
        .is_err());
    fixture.reopen_target();
    let response = fixture.endpoint().finish(exchange, &request).unwrap();
    assert!(
        fixture
            .verify_response(
                identity,
                target,
                fixture.intent(),
                &context,
                &request,
                &response
            )
            .unwrap()
            .phase
            == protocol::Phase::Declined
    );
    assert!(fixture.endpoint().test_pending().is_none());
    let other = (fixture.target + 1) % 3;
    let mut wrong_source = fixture.intent().clone();
    wrong_source.initiating_node = fixture.cluster.configs[other].node_id;
    let invalid = fixture
        .begin(&fixture.cluster.identities[other], target, &wrong_source)
        .unwrap();
    assert!(fixture
        .endpoint()
        .challenge(wrong_source.initiating_node, &invalid)
        .is_err());
    for mode in [Distribution::ManualOnly, Distribution::CompromiseRecovery] {
        let mut intent = fixture.intent().clone();
        intent.distribution = mode;
        intent.target_nodes.clear();
        let begin = fixture.begin(identity, target, &intent).unwrap();
        assert!(fixture
            .endpoint()
            .challenge(identity.node_id(), &begin)
            .is_err());
    }
    let mut excessive = fixture.intent().clone();
    excessive.expires_at = crate::identity::now() + 7200;
    let begin = fixture.begin(identity, target, &excessive).unwrap();
    assert!(fixture
        .endpoint()
        .challenge(identity.node_id(), &begin)
        .is_err());
}

#[test]
fn key_preparation_capacity_poisoning_and_owner_close_never_install_keys() {
    let mut fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let permits = (0..4)
        .map(|_| fixture.endpoint().admit().unwrap())
        .collect::<Vec<_>>();
    assert!(fixture.endpoint().admit().is_err());
    fixture.cluster.nodes[fixture.leader].barrier(true).unwrap();
    drop(permits);
    assert!(
        fixture
            .wire(fixture.intent(), fixture.payload.as_slice())
            .unwrap()
            .phase
            == protocol::Phase::Prepared
    );
    fixture.cluster.stores[fixture.target].poison_key_preparation_for_test();
    fixture.endpoint().test_cleanup();
    assert!(fixture.endpoint().test_pending().is_none());
    assert!(fixture
        .wire(fixture.intent(), fixture.payload.as_slice())
        .is_err());
    // A lifecycle reset must recover poison even if no cleanup/status call
    // happened between the fault and explicit sealing.
    fixture.cluster.stores[fixture.target].poison_key_preparation_for_test();
    fixture.cluster.stores[fixture.target].begin_seal();
    fixture.cluster.stores[fixture.target].finish_seal();
    fixture.reopen_target();
    assert!(
        fixture
            .wire(fixture.intent(), fixture.payload.as_slice())
            .unwrap()
            .phase
            == protocol::Phase::Prepared
    );
    let node = fixture.cluster.nodes[fixture.target].clone();
    let (_begin, retained_challenge, _request, _context) = fixture.exchange();
    assert!(retained_challenge.test_secret_present());
    let owner = fixture.cluster.stores.remove(fixture.target);
    assert_eq!(Arc::strong_count(&owner), 1);
    drop(owner);
    assert!(!retained_challenge.test_secret_present());
    assert!(node.key_preparation.test_pending().is_none());
    assert_eq!(node.key_version.load(Ordering::Acquire), 0);
}

#[test]
fn key_preparation_replay_metadata_is_bounded_without_forgetting_live_intents() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    for attempt in 0..16u32 {
        let mut intent = fixture.intent().clone();
        intent.session_id = format!("{attempt:032x}");
        assert!(
            fixture
                .wire(&intent, fixture.payload.as_slice())
                .unwrap()
                .phase
                == protocol::Phase::Prepared
        );
        fixture.cluster.stores[fixture.target].expire_key_preparation_for_test();
        fixture.endpoint().test_cleanup();
    }
    let mut intent = fixture.intent().clone();
    intent.session_id = "f".repeat(32);
    assert!(
        fixture
            .wire(&intent, fixture.payload.as_slice())
            .unwrap()
            .phase
            == protocol::Phase::Declined
    );
    assert!(fixture.endpoint().test_pending().is_none());
    assert_eq!(
        fixture.cluster.stores[fixture.target].storage_key_version(),
        1
    );
}

#[test]
fn key_preparation_changed_authority_during_decode_cannot_stage_or_confirm() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let (_begin, exchange, request, _context) = fixture.exchange();
    let (started, started_rx) = std::sync::mpsc::sync_channel(1);
    let (release, release_rx) = std::sync::mpsc::sync_channel(1);
    fixture.endpoint().test_pause_decode(started, release_rx);
    let endpoint = fixture.endpoint().clone();
    let worker = std::thread::spawn(move || endpoint.finish(exchange, &request));
    started_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let (reply, done) = std::sync::mpsc::sync_channel(1);
    fixture.cluster.nodes[fixture.target]
        .events
        .try_send(Event::RefreshPeerAuthority(reply))
        .unwrap();
    done.recv_timeout(Duration::from_secs(3)).unwrap().unwrap();
    release.send(()).unwrap();
    assert!(worker.join().unwrap().is_err());
    assert!(fixture.endpoint().test_pending().is_none());
    assert!(fixture.cluster.stores[fixture.target].is_available());
    assert_eq!(
        fixture.cluster.stores[fixture.target].storage_key_version(),
        1
    );
    assert!(
        fixture
            .wire(fixture.intent(), fixture.payload.as_slice())
            .unwrap()
            .phase
            == protocol::Phase::Prepared
    );
}

#[test]
fn key_preparation_source_proposal_refuses_reconciled_replacement_capture() {
    let mut fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    assert!(fixture
        .prepared
        .live(&fixture.cluster.stores[fixture.leader]));
    let (reply, done) = std::sync::mpsc::sync_channel(1);
    fixture.cluster.nodes[fixture.leader]
        .events
        .try_send(Event::RefreshPeerAuthority(reply))
        .unwrap();
    done.recv_timeout(Duration::from_secs(3)).unwrap().unwrap();
    assert!(!fixture
        .prepared
        .live(&fixture.cluster.stores[fixture.leader]));
    assert!(fixture.cluster.stores[fixture.leader]
        .prepare_required_targets(&mut fixture.prepared, &[27; 32], "test", || true,)
        .is_err());
    assert!(fixture.endpoint().test_pending().is_none());
}

#[test]
fn key_preparation_seal_drains_local_plaintext_work_and_wipes_unconsumed_challenges() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let (_begin, exchange, request, _context) = fixture.exchange();
    let (started, started_rx) = std::sync::mpsc::sync_channel(1);
    let (release, release_rx) = std::sync::mpsc::sync_channel(1);
    fixture.endpoint().test_pause_decode(started, release_rx);
    let endpoint = fixture.endpoint().clone();
    let worker = std::thread::spawn(move || endpoint.finish(exchange, &request));
    started_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    fixture.cluster.stores[fixture.target].begin_seal();
    let store = fixture.cluster.stores[fixture.target].clone();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = done.clone();
    let seal = std::thread::spawn(move || {
        store.finish_seal();
        observed.store(true, Ordering::Release);
    });
    std::thread::sleep(Duration::from_millis(50));
    assert!(!done.load(Ordering::Acquire));
    release.send(()).unwrap();
    worker.join().unwrap().unwrap();
    seal.join().unwrap();
    assert_eq!(fixture.cluster.stores[fixture.target].state(), "sealed");
    assert!(fixture.endpoint().test_pending().is_none());
}

#[test]
fn key_preparation_voter_shutdown_invalidates_retained_challenge_and_pending_keyring() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    assert!(
        fixture
            .wire(fixture.intent(), fixture.payload.as_slice())
            .unwrap()
            .phase
            == protocol::Phase::Prepared
    );
    let (_begin, exchange, _request, _context) = fixture.exchange();
    assert!(exchange.test_secret_present());
    fixture.cluster.nodes[fixture.target].shutdown();
    assert!(!exchange.test_secret_present());
    assert!(fixture.endpoint().test_pending().is_none());
    assert!(fixture.endpoint().admit().is_err());
}

#[test]
fn committed_preparation_adopts_exact_keys_preserves_customer_data_and_survives_failover() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut fixture = Fixture::new(cipher);
        fixture
            .cluster
            .insert(fixture.leader, "rotation-customer-key")
            .unwrap();
        fixture.cluster.sync(fixture.target);
        let original = fixture.cluster.stores[fixture.target]
            .load("test", "rotation-customer-key")
            .unwrap()
            .secret;
        assert!(
            fixture
                .wire(fixture.intent(), fixture.payload.as_slice())
                .unwrap()
                .phase
                == protocol::Phase::Prepared
        );
        fixture.cluster.stores[fixture.leader]
            .prepare_required_targets(&mut fixture.prepared, &[27; 32], "operator", || true)
            .unwrap();
        let receipt = fixture.cluster.stores[fixture.leader]
            .commit_maintenance(&mut fixture.prepared, &[27; 32], None, "operator", || true)
            .unwrap();
        fixture.cluster.sync(fixture.target);
        assert!(fixture.cluster.stores[fixture.target].is_available());
        assert_eq!(
            fixture.cluster.stores[fixture.target].storage_key_version(),
            2
        );
        assert_eq!(
            fixture.cluster.stores[fixture.target]
                .last_key_operation()
                .unwrap()
                .intent_sha384,
            receipt.intent_sha384
        );
        assert!(
            fixture.cluster.stores[fixture.target]
                .load("test", "rotation-customer-key")
                .unwrap()
                .secret
                .as_slice()
                == original.as_slice()
        );
        assert!(fixture.endpoint().test_pending().is_none());
        let excluded = (fixture.target + 1) % 3;
        fixture.cluster.sync(excluded);
        assert_eq!(fixture.cluster.stores[excluded].state(), "sealed");
        fixture.cluster.stop(fixture.leader);
        let leader = fixture.cluster.leader(&[fixture.leader]);
        assert_eq!(leader, fixture.target);
        assert!(
            fixture.cluster.stores[leader]
                .load("test", "rotation-customer-key")
                .unwrap()
                .secret
                .as_slice()
                == original.as_slice()
        );
        fixture.cluster.stop(fixture.target);
        let old = fixture.cluster.stores.remove(fixture.target);
        drop(old);
        let path = fixture.cluster.configs[fixture.target]
            .directory
            .join("state.sqlite");
        let reopened = Arc::new(
            Store::sealed_with_cipher(
                &path,
                &fixture.cluster.registry,
                cipher,
                fixture.cluster.identities[fixture.target].clone(),
            )
            .unwrap(),
        );
        fixture.cluster.stores.insert(fixture.target, reopened);
        fixture.cluster.restart(fixture.target);
        fixture.cluster.sync(fixture.target);
        assert_eq!(fixture.cluster.stores[fixture.target].state(), "sealed");
        fixture.reopen_target();
        assert!(
            fixture.cluster.stores[fixture.target]
                .load("test", "rotation-customer-key")
                .unwrap()
                .secret
                .as_slice()
                == original.as_slice()
        );
    }
}

#[test]
fn committed_preparation_does_not_reopen_a_sealing_target_or_resurrect_an_expired_lease() {
    for expired in [false, true] {
        let mut fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
        assert!(
            fixture
                .wire(fixture.intent(), fixture.payload.as_slice())
                .unwrap()
                .phase
                == protocol::Phase::Prepared
        );
        fixture.cluster.stores[fixture.leader]
            .prepare_required_targets(&mut fixture.prepared, &[27; 32], "operator", || true)
            .unwrap();
        if expired {
            fixture.cluster.stores[fixture.target].expire_key_preparation_for_test();
        } else {
            fixture.cluster.stores[fixture.target].begin_seal();
        }
        fixture.cluster.stores[fixture.leader]
            .commit_maintenance(&mut fixture.prepared, &[27; 32], None, "operator", || true)
            .unwrap();
        fixture.cluster.sync(fixture.target);
        assert!(!fixture.cluster.stores[fixture.target].is_available());
        assert!(fixture.endpoint().test_pending().is_none());
        assert_eq!(
            fixture.cluster.nodes[fixture.target]
                .key_version
                .load(Ordering::Acquire),
            0
        );
        if !expired {
            assert_eq!(fixture.cluster.stores[fixture.target].state(), "sealing");
            fixture.cluster.stores[fixture.target].finish_seal();
        }
    }
}

#[test]
fn source_distribution_requires_current_quorum_live_authority_and_fresh_complete_acknowledgements()
{
    let mut fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let source = &fixture.cluster.stores[fixture.leader];
    assert!(source
        .commit_maintenance(&mut fixture.prepared, &[27; 32], None, "operator", || true)
        .is_err());
    assert!(source
        .prepare_required_targets(&mut fixture.prepared, &[28; 32], "operator", || true)
        .is_err());
    assert!(fixture.endpoint().test_pending().is_none());
    assert!(source
        .prepare_required_targets(&mut fixture.prepared, &[27; 32], "operator", || false)
        .is_err());
    assert!(fixture.endpoint().test_pending().is_none());
    source
        .prepare_required_targets(&mut fixture.prepared, &[27; 32], "operator", || true)
        .unwrap();
    assert!(source
        .commit_maintenance(&mut fixture.prepared, &[27; 32], None, "operator", || false)
        .is_err());
    assert_eq!(source.hierarchy_generation(), 1);
    fixture.prepared.expire_prepared_targets_for_test();
    assert!(source
        .commit_maintenance(&mut fixture.prepared, &[27; 32], None, "operator", || true)
        .is_err());
    assert_eq!(source.storage_key_version(), 1);
    assert!(source.last_key_operation().is_none());
}

#[test]
fn source_distribution_cannot_silently_exclude_a_failed_required_target() {
    let mut fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let targets = (0..3).filter(|i| *i != fixture.leader).collect::<Vec<_>>();
    fixture.prepared.intent.target_nodes = targets
        .iter()
        .map(|i| fixture.cluster.configs[*i].node_id)
        .collect();
    fixture.prepared.intent_sha384 = fixture.prepared.intent.digest().unwrap();
    let failed = targets[1];
    fixture.cluster.stores[failed].begin_seal();
    fixture.cluster.stores[failed].finish_seal();
    let source = &fixture.cluster.stores[fixture.leader];
    assert!(source
        .prepare_required_targets(&mut fixture.prepared, &[27; 32], "operator", || true)
        .is_err());
    assert!(fixture.cluster.stores[targets[0]]
        .pending_key_preparation()
        .is_none());
    assert!(source
        .commit_maintenance(&mut fixture.prepared, &[27; 32], None, "operator", || true)
        .is_err());
    assert_eq!(source.hierarchy_generation(), 1);
    assert_eq!(source.storage_key_version(), 1);
}

#[test]
fn key_preparation_control_retirement_blocks_late_challenges_and_wipes_exact_pending_secrets() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let fixture = Fixture::new(cipher);
        assert_eq!(
            fixture.control(PreparationAction::Status).unwrap().phase,
            PreparationPhase::Unknown
        );
        let (_, exchange, request, context) = fixture.exchange();
        assert!(exchange.test_secret_present());
        let retired = fixture.control(PreparationAction::Cancel).unwrap();
        assert_eq!(retired.phase, PreparationPhase::Retired);
        assert!(!retired.committed);
        assert!(!exchange.test_secret_present());
        if let Ok(response) = fixture.endpoint().finish(exchange, &request) {
            assert!(
                fixture
                    .verify_response(
                        &fixture.cluster.identities[fixture.leader],
                        fixture.cluster.configs[fixture.target].node_id,
                        fixture.intent(),
                        &context,
                        &request,
                        &response,
                    )
                    .unwrap()
                    .phase
                    == protocol::Phase::Declined
            );
        }
        assert_eq!(
            fixture.control(PreparationAction::Cancel).unwrap().phase,
            PreparationPhase::Retired
        );
        assert_eq!(
            fixture.control(PreparationAction::Status).unwrap().phase,
            PreparationPhase::Retired
        );
        assert!(fixture
            .wire(fixture.intent(), fixture.payload.as_slice())
            .is_err());
        assert!(fixture.cluster.stores[fixture.target].is_available());
        assert_eq!(
            fixture.cluster.stores[fixture.target].storage_key_version(),
            1
        );
    }
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let begin = fixture
        .begin(
            &fixture.cluster.identities[fixture.leader],
            fixture.cluster.configs[fixture.target].node_id,
            fixture.intent(),
        )
        .unwrap();
    assert_eq!(
        fixture.control(PreparationAction::Cancel).unwrap().phase,
        PreparationPhase::Retired
    );
    assert!(fixture
        .endpoint()
        .challenge(fixture.cluster.configs[fixture.leader].node_id, &begin)
        .is_err());
}

#[test]
fn key_preparation_control_cancels_staged_keys_without_changing_resident_admission() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    fixture
        .wire(fixture.intent(), fixture.payload.as_slice())
        .unwrap();
    let prepared = fixture.control(PreparationAction::Status).unwrap();
    assert_eq!(prepared.phase, PreparationPhase::Prepared);
    assert!(prepared.expires_at.is_some());
    assert_eq!(
        fixture.control(PreparationAction::Cancel).unwrap().phase,
        PreparationPhase::Retired
    );
    assert!(fixture.endpoint().test_pending().is_none());
    assert!(fixture.cluster.stores[fixture.target].is_available());
    assert!(fixture.cluster.nodes[fixture.target].status().key_ready);
    assert!(fixture
        .wire(fixture.intent(), fixture.payload.as_slice())
        .is_err());
}

#[test]
fn key_preparation_control_retirement_prevents_late_staging_after_local_decode_started() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let (_, exchange, request, _) = fixture.exchange();
    let (started, started_rx) = std::sync::mpsc::sync_channel(1);
    let (release, release_rx) = std::sync::mpsc::sync_channel(1);
    fixture.endpoint().test_pause_decode(started, release_rx);
    let endpoint = fixture.endpoint().clone();
    let worker = std::thread::spawn(move || endpoint.finish(exchange, &request));
    started_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let retired = fixture.control(PreparationAction::Cancel).unwrap();
    assert_eq!(retired.phase, PreparationPhase::Retired);
    release.send(()).unwrap();
    let _declined = worker.join().unwrap();
    assert!(fixture.endpoint().test_pending().is_none());
    assert_eq!(
        fixture.control(PreparationAction::Status).unwrap().phase,
        PreparationPhase::Retired
    );
}

#[test]
fn key_preparation_control_never_cancels_committed_adoption_and_survives_leader_change() {
    let mut fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    fixture.cluster.stores[fixture.leader]
        .prepare_required_targets(&mut fixture.prepared, &[27; 32], "operator", || true)
        .unwrap();
    fixture.cluster.stores[fixture.leader]
        .commit_maintenance(&mut fixture.prepared, &[27; 32], None, "operator", || true)
        .unwrap();
    let committed = fixture.control(PreparationAction::Cancel).unwrap();
    assert!(committed.committed);
    assert_eq!(committed.phase, PreparationPhase::Committed);
    assert!(fixture.endpoint().test_pending().is_some());
    fixture.cluster.sync(fixture.target);
    let adopted = fixture.control(PreparationAction::Status).unwrap();
    assert!(adopted.committed);
    assert_eq!(adopted.phase, PreparationPhase::Adopted);
    fixture.cluster.stop(fixture.leader);
    fixture.cluster.leader(&[fixture.leader]);
    let source = (0..3)
        .find(|i| *i != fixture.leader && *i != fixture.target)
        .unwrap();
    let historical = fixture
        .control_from(source, PreparationAction::Cancel)
        .unwrap();
    assert!(historical.committed);
    assert_eq!(historical.phase, PreparationPhase::Adopted);
    fixture.cluster.stores[fixture.target].begin_seal();
    fixture.cluster.stores[fixture.target].finish_seal();
    let sealed = fixture
        .control_from(source, PreparationAction::Status)
        .unwrap();
    assert!(sealed.committed);
    assert_eq!(sealed.phase, PreparationPhase::Sealed);
    assert!(!fixture.cluster.stores[fixture.target].is_available());
}

#[test]
fn key_preparation_control_binds_requests_purposes_and_fresh_majority_observations() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    let identity = &fixture.cluster.identities[fixture.leader];
    let target = fixture.cluster.configs[fixture.target].node_id;
    let request = fixture
        .control_request(
            identity,
            target,
            fixture.intent(),
            PreparationAction::Status,
        )
        .unwrap();
    let response = fixture
        .endpoint()
        .control(identity.node_id(), &request)
        .unwrap();
    fixture
        .verify_control_response(identity, target, &request, &response)
        .unwrap();
    let another = fixture
        .control_request(
            identity,
            target,
            fixture.intent(),
            PreparationAction::Status,
        )
        .unwrap();
    assert!(fixture
        .verify_control_response(identity, target, &another, &response)
        .is_err());
    let mut altered: serde_json::Value = serde_json::from_slice(&request).unwrap();
    altered["action"] = "cancel".into();
    assert!(fixture
        .endpoint()
        .control(identity.node_id(), &serde_json::to_vec(&altered).unwrap())
        .is_err());
    let mut altered: serde_json::Value = serde_json::from_slice(&request).unwrap();
    altered["proof"]["purpose"] = "key-preparation-request".into();
    assert!(fixture
        .endpoint()
        .control(identity.node_id(), &serde_json::to_vec(&altered).unwrap())
        .is_err());
    fixture.cluster.nodes[fixture.target].partition(
        (0..3)
            .filter(|i| *i != fixture.target)
            .map(|i| fixture.cluster.configs[i].node_id)
            .collect(),
    );
    for i in 0..3 {
        if i != fixture.target {
            fixture.cluster.nodes[i].partition(vec![target]);
        }
    }
    assert!(fixture.control(PreparationAction::Status).is_err());
}

#[test]
fn key_preparation_control_application_fence_excludes_local_apply_without_blocking_majority() {
    let fixture = Fixture::new(StorageCipher::ChaCha20Poly1305);
    fixture.cluster.nodes[fixture.target]
        .barrier(false)
        .unwrap();
    let node = fixture.cluster.nodes[fixture.target].clone();
    let (entered, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release, release_rx) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        node.with_application_view(Instant::now() + Duration::from_secs(5), || {
            entered.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(4)).unwrap();
            Ok(())
        })
    });
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let database = rusqlite::Connection::open(
        fixture.cluster.configs[fixture.target]
            .directory
            .join("state.sqlite"),
    )
    .unwrap();
    let before: i64 = database
        .query_row(
            "SELECT applied FROM cluster_state WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let before = u64::try_from(before).unwrap();
    let result = fixture.cluster.nodes[fixture.leader].barrier(true);
    let during = fixture.cluster.nodes[fixture.target].status().applied_index;
    release.send(()).unwrap();
    worker.join().unwrap().unwrap();
    result.unwrap();
    assert!(
        during <= before,
        "target published application while its observation fence was held"
    );
    fixture.cluster.nodes[fixture.target]
        .barrier(false)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while fixture.cluster.nodes[fixture.target].status().applied_index <= before {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!fixture.cluster.nodes[fixture.target].status().faulted);
}

#[test]
fn key_preparation_historical_outcomes_survive_superseding_rotation_and_report_unreachable_targets()
{
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut fixture = Fixture::new(cipher);
        fixture.cluster.stores[fixture.leader]
            .prepare_required_targets(&mut fixture.prepared, &[27; 32], "operator", || true)
            .unwrap();
        let first = fixture.cluster.stores[fixture.leader]
            .commit_maintenance(&mut fixture.prepared, &[27; 32], None, "operator", || true)
            .unwrap();
        fixture.cluster.sync(fixture.target);
        let observed = fixture.cluster.nodes[fixture.leader]
            .observe_storage_targets(fixture.intent(), PreparationAction::Status, &|| true)
            .unwrap();
        assert_eq!(observed.len(), 1);
        assert_eq!(
            observed[0].observation.as_ref().unwrap().phase,
            PreparationPhase::Adopted
        );
        fixture.cluster.stores[fixture.leader]
            .maintain_keys(
                Operation::RotateStorage,
                &[27; 32],
                None,
                &"d".repeat(32),
                "operator",
            )
            .unwrap();
        let superseded = fixture.control(PreparationAction::Cancel).unwrap();
        assert!(superseded.committed);
        assert_eq!(superseded.phase, PreparationPhase::Superseded);
        fixture.cluster.stores[fixture.leader].begin_seal();
        fixture.cluster.stores[fixture.leader].finish_seal();
        assert_eq!(
            fixture.cluster.stores[fixture.leader]
                .maintenance_receipt(&first.intent)
                .unwrap()
                .unwrap()
                .intent_sha384,
            first.intent_sha384
        );
        assert!(fixture.cluster.nodes[fixture.leader]
            .observe_storage_targets(fixture.intent(), PreparationAction::Status, &|| false,)
            .is_err());
        fixture.cluster.stop(fixture.target);
        let unreachable = fixture.cluster.nodes[fixture.leader]
            .observe_storage_targets(fixture.intent(), PreparationAction::Status, &|| true)
            .unwrap();
        assert_eq!(unreachable.len(), 1);
        assert_eq!(
            unreachable[0].target_node,
            fixture.cluster.configs[fixture.target].node_id
        );
        assert!(unreachable[0].observation.is_none());
        assert!(fixture.cluster.stores[fixture.leader]
            .maintenance_receipt(&first.intent)
            .unwrap()
            .is_some());
        assert!(!fixture.cluster.stores[fixture.leader].is_available());
    }
}
