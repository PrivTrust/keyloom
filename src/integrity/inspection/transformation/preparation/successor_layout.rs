//! Structural preflight for proposed successor data paths. This does not inspect
//! custody, authorize staged inspection, prove readiness or grant admission.
use super::*;
use std::path::Component as PathComponent;

/// Exact component-to-root mapping derived from a previously verified prepared
/// graph. No serialized value of this type is accepted as inspection authority.
pub struct Layout {
    roots: BTreeMap<Component, PathBuf>,
}

pub(super) fn absolute_clean(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, PathComponent::RootDir | PathComponent::Normal(_)))
        && path.as_os_str() == path.components().collect::<PathBuf>().as_os_str()
}

impl Layout {
    /// Checks only the structural evidence supplied by the caller. The caller
    /// must authenticate the preparation and independently verify live custody.
    pub fn from_evidence(evidence: &Evidence) -> Result<Self> {
        if evidence.components.is_empty() || evidence.components.len() > 48 {
            return Err("invalid successor layout component bounds");
        }
        let mut roots = BTreeMap::new();
        for entry in &evidence.components {
            let path = &entry.directory.path;
            let expected_kind = match entry.component.kind {
                Kind::Service => crate::admission::Kind::Service,
                Kind::LocalAudit => crate::admission::Kind::LocalAudit,
                Kind::Receiver => crate::admission::Kind::Receiver,
            };
            entry.admission.validate(
                expected_kind,
                &entry.component.scope,
                entry.component.node_id,
            )?;
            if !absolute_clean(path)
                || path.parent().is_none()
                || roots
                    .values()
                    .any(|other: &PathBuf| path.starts_with(other) || other.starts_with(path))
                || roots
                    .insert(entry.component.clone(), path.clone())
                    .is_some()
            {
                return Err("successor layout has ambiguous or overlapping component roots");
            }
        }
        Ok(Self { roots })
    }

    /// Rejects omitted, duplicate, unexpected and redirected component paths
    /// before any component database, lock or ownership anchor is opened.
    /// Filesystem aliases are deliberately not resolved by this pure check.
    pub fn check_artifacts(&self, artifacts: &[Artifact]) -> Result<()> {
        if artifacts.len() != self.roots.len() {
            return Err("successor configuration does not cover the complete prepared roster");
        }
        let mut seen = BTreeSet::new();
        for artifact in artifacts {
            let component = Component::artifact(artifact);
            let root = self
                .roots
                .get(&component)
                .ok_or("successor configuration names an unprepared component")?;
            if !seen.insert(component) {
                return Err("successor configuration repeats a prepared component");
            }
            let (actual, expected) = match artifact {
                Artifact::Service { database, raft, .. } => {
                    if raft.as_ref().is_some_and(|r| {
                        !absolute_clean(&r.config.directory) || r.config.directory != *root
                    }) {
                        return Err("successor Raft directory differs from prepared service root");
                    }
                    (database, root.join("store.sqlite"))
                }
                Artifact::LocalAudit { descriptor, .. } => (&descriptor.directory, root.clone()),
                Artifact::Receiver { database, .. } => (database, root.join("archive.sqlite")),
            };
            if !absolute_clean(actual) || *actual != expected {
                return Err("successor data path differs from exact prepared component root");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component(node_id: u64) -> Component {
        Component {
            kind: Kind::Service,
            scope: "service".into(),
            node_id,
        }
    }
    fn artifact(node_id: u64, path: &str) -> Artifact {
        Artifact::Service {
            database: path.into(),
            scope: "service".into(),
            node_id,
            raft: None,
        }
    }
    fn layout() -> Layout {
        Layout {
            roots: [
                (component(1), PathBuf::from("/prepared/node1")),
                (component(2), PathBuf::from("/prepared/node2")),
            ]
            .into(),
        }
    }
    fn evidence(paths: &[&str]) -> Evidence {
        Evidence {
            components: paths
                .iter()
                .enumerate()
                .map(|(index, path)| {
                    let component = component(index as u64 + 1);
                    PreparedComponent {
                        admission: crate::admission::Binding {
                            version: 1,
                            kind: crate::admission::Kind::Service,
                            scope: component.scope.clone(),
                            node_id: component.node_id,
                            instance_id: "a".repeat(32),
                        },
                        component,
                        directory: staging::Parent {
                            path: path.into(),
                            device: 1,
                            inode: index as u64 + 1,
                            uid: 1,
                        },
                        receipt_sha384: "a".repeat(96),
                        manifest_sha384: "b".repeat(96),
                        marker_sha384: "c".repeat(96),
                    }
                })
                .collect(),
            authorities: vec![],
            common_checkpoints: vec![],
        }
    }
    #[test]
    fn evidence_rejects_overlapping_roots_and_inconsistent_bindings() {
        assert!(Layout::from_evidence(&evidence(&["/prepared/one", "/prepared/two"])).is_ok());
        for paths in [
            vec![],
            vec!["/"],
            vec!["relative"],
            vec!["/prepared/a", "/prepared/a"],
            vec!["/prepared/a", "/prepared/a/nested"],
        ] {
            assert!(Layout::from_evidence(&evidence(&paths)).is_err());
        }
        let mut invalid = evidence(&["/prepared/one"]);
        invalid.components[0].admission.node_id = 2;
        assert!(Layout::from_evidence(&invalid).is_err());
        invalid.components[0].admission.node_id = 1;
        invalid.components[0].admission.kind = crate::admission::Kind::Receiver;
        assert!(Layout::from_evidence(&invalid).is_err());
    }
    #[test]
    fn exact_complete_paths_are_structurally_accepted_only() {
        assert!(layout()
            .check_artifacts(&[
                artifact(2, "/prepared/node2/store.sqlite"),
                artifact(1, "/prepared/node1/store.sqlite"),
            ])
            .is_ok());
    }
    #[test]
    fn missing_duplicate_and_foreign_members_are_refused() {
        assert!(layout()
            .check_artifacts(&[artifact(1, "/prepared/node1/store.sqlite")])
            .is_err());
        for node in [1, 3] {
            assert!(layout()
                .check_artifacts(&[
                    artifact(1, "/prepared/node1/store.sqlite"),
                    artifact(node, "/prepared/node2/store.sqlite"),
                ])
                .is_err());
        }
    }
    #[test]
    fn redirected_and_traversal_paths_are_refused() {
        for path in [
            "/original/store.sqlite",
            "/prepared/node2/store.sqlite",
            "/prepared/node1/../node1/store.sqlite",
            "prepared/node1/store.sqlite",
            "/prepared//node1/store.sqlite",
            "/prepared/node1/./store.sqlite",
        ] {
            assert!(layout()
                .check_artifacts(&[
                    artifact(1, path),
                    artifact(2, "/prepared/node2/store.sqlite"),
                ])
                .is_err());
        }
    }
    #[test]
    fn raft_cannot_redirect_ownership_to_another_root() {
        let mut first = artifact(1, "/prepared/node1/store.sqlite");
        if let Artifact::Service { raft, .. } = &mut first {
            *raft = Some(Box::new(RaftFiles {
                config: crate::cluster::Config {
                    authority: None,
                    cluster_id: "cluster".into(),
                    node_id: 1,
                    listen: "127.0.0.1:9000".parse().unwrap(),
                    directory: "/prepared/node2".into(),
                    certificate_file: "/public/cert.pem".into(),
                    private_key_file: "/private/key.pem".into(),
                    ca_file: "/public/ca.pem".into(),
                    peers: vec![],
                },
                expected_manifest_sha384: "a".repeat(96),
                identity_policy: "b".repeat(96),
            }));
        }
        assert!(layout()
            .check_artifacts(&[first, artifact(2, "/prepared/node2/store.sqlite")])
            .is_err());
    }
    #[test]
    fn all_component_kinds_require_their_exact_payload_locations() {
        let mut local = component(1);
        local.kind = Kind::LocalAudit;
        let mut receiver = component(2);
        receiver.kind = Kind::Receiver;
        let layout = Layout {
            roots: [
                (local, PathBuf::from("/prepared/local")),
                (receiver, PathBuf::from("/prepared/receiver")),
            ]
            .into(),
        };
        let local = Artifact::LocalAudit {
            descriptor: crate::local_audit::Descriptor {
                directory: "/prepared/local".into(),
                database_id: "a".repeat(32),
                limits: crate::audit_outbox::Limits::default(),
            },
            scope: "service".into(),
            node_id: 1,
            storage_cipher: crate::envelope::StorageCipher::default(),
        };
        let receiver = Artifact::Receiver {
            database: "/prepared/receiver/archive.sqlite".into(),
            source_scope: "source".into(),
            receiver_scope: "service".into(),
            receiver_node: 2,
            limits: crate::audit_receiver::Limits {
                records: 1,
                envelope_bytes: 1024,
            },
            retention: None,
        };
        assert!(layout
            .check_artifacts(&[local.clone(), receiver.clone()])
            .is_ok());
        let mut wrong = receiver;
        if let Artifact::Receiver { database, .. } = &mut wrong {
            *database = "/prepared/receiver/store.sqlite".into();
        }
        assert!(layout.check_artifacts(&[local, wrong]).is_err());
    }
}
