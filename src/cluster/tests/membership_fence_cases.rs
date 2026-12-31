use super::*;

#[test]
fn membership_fence_blocks_all_normal_proposal_sources_and_releases_on_error() {
    for size in [3, 5] {
        for cipher in [
            crate::envelope::StorageCipher::ChaCha20Poly1305,
            crate::envelope::StorageCipher::Aes256Gcm,
        ] {
            let cluster = TestCluster::with_size_and_cipher(size, cipher);
            let leader = cluster.leader(&[]);
            let node = &cluster.nodes[leader];
            let other = (leader + 1) % size;
            node.with_membership_fence(|position| {
                assert!(position.term > 0 && position.next_index > 0);
                assert!(node.barrier(true).is_err());
                assert!(node.with_membership_fence(|_| Ok(())).is_err());
                assert!(cluster.stores[leader]
                    .audit(&serde_json::json!({"operation":"fence_test","state":"blocked_local"}))
                    .is_err());
                assert!(cluster.stores[other]
                    .audit(&serde_json::json!({"operation":"fence_test","state":"blocked_peer"}))
                    .is_err());
                // Unrelated releases cannot open the current owner's fence.
                node.events
                    .try_send(Event::MembershipFence(
                        super::super::membership_fence::Action::Release([0; 16]),
                    ))
                    .unwrap();
                assert!(node.barrier(true).is_err());
                Ok(())
            })
            .unwrap();
            node.barrier(true).unwrap();
            // Follower forwarding reaches the same leader gate, even when the
            // follower accepted the request before learning about the fence.
            node.with_membership_fence(|_| {
                assert!(cluster.nodes[other].barrier(false).is_err());
                Ok(())
            })
            .unwrap();
            assert!(node
                .with_membership_fence::<()>(|_| Err("test inspection rejected"))
                .is_err());
            node.barrier(true).unwrap();
            cluster.stores[leader]
                .audit(&serde_json::json!({"operation":"fence_test","state":"released"}))
                .unwrap();
            let db = cluster.stores[leader].test_hold_database();
            let events: i64 = db
                .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
                .unwrap();
            assert_eq!(events, 1, "a blocked source appended an audit event");
        }
    }
}

#[test]
fn membership_fence_expiry_cannot_return_a_stale_capture() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    assert!(cluster.nodes[leader]
        .with_membership_fence(|_| {
            std::thread::sleep(Duration::from_secs(6));
            Ok("stale")
        })
        .is_err());
    cluster.nodes[leader].barrier(true).unwrap();
}

#[test]
fn membership_fence_is_invalidated_by_leadership_loss_and_does_not_block_the_majority() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let node = &cluster.nodes[leader];
    assert!(node
        .with_membership_fence(|_| {
            let peers = (0..3).filter(|i| *i != leader).collect::<Vec<_>>();
            node.partition(peers.iter().map(|i| cluster.configs[*i].node_id).collect());
            for i in &peers {
                cluster.nodes[*i].partition(vec![cluster.configs[leader].node_id]);
            }
            let successor = cluster.leader(&[leader]);
            cluster.nodes[successor].barrier(true)?;
            let until = Instant::now() + Duration::from_secs(5);
            while node.status().is_leader && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(())
        })
        .is_err());
}
