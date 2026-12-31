//! Deterministic public settings compilation. Private references are supplied by
//! local custodians; their files are never opened or copied by this module.
use super::*;
use rustix::fs::Mode;
use serde_json::Value;

const VERSION: u32 = 1;
const MANIFEST: &str = "generation.json";
const INSTALLATION: &str = "installation.json";
const BOUND: u64 = 64 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub component: Component,
    pub signing_key_file: PathBuf,
    pub socket: Option<PathBuf>,
    pub operator_socket: Option<PathBuf>,
    pub raft_private_key_file: Option<PathBuf>,
    pub publisher_private_key_file: Option<PathBuf>,
    pub receiver_private_key_file: Option<PathBuf>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u32,
    pub credentials: Vec<Credentials>,
}
impl Request {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, 1024 * 1024)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalPublicFile {
    pub logical_path: PathBuf,
    pub content_file: PathBuf,
    pub bytes: u64,
    pub sha384: String,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeneratedFile {
    name: String,
    bytes: u64,
    sha384: String,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    prepared_sha384: String,
    request_sha384: String,
    directory: staging::Parent,
    files: Vec<GeneratedFile>,
    external_public_files: Vec<ExternalPublicFile>,
}
#[derive(Serialize)]
pub struct Generated {
    pub result: &'static str,
    pub prepared_sha384: String,
    pub manifest_sha384: String,
    pub installation: PathBuf,
    pub external_public_files: Vec<ExternalPublicFile>,
    pub reconciled_existing: bool,
    pub configuration_generated: bool,
    pub public_configuration_checked: bool,
    pub private_credentials_verified: bool,
    pub ready: bool,
    pub activated: bool,
}

fn json(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| "successor settings encoding failed")
}
fn field(value: &Value, key: &str) -> Result<PathBuf> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .ok_or("captured public configuration path is missing")
}
fn optional(value: &Value, key: &str) -> Result<Option<PathBuf>> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(path)) => Ok(Some(path.into())),
        _ => Err("captured optional configuration path is invalid"),
    }
}
fn set(value: &mut Value, key: &str, path: &Path) -> Result<()> {
    value
        .as_object_mut()
        .ok_or("captured component configuration is not an object")?
        .insert(
            key.into(),
            serde_json::to_value(path).map_err(|_| "invalid successor settings path")?,
        );
    Ok(())
}
fn captured_json(sources: &mut Sources, path: &Path) -> Result<Value> {
    serde_json::from_slice(&sources.captured_bytes(path, 262144)?)
        .map_err(|_| "invalid captured component settings")
}
fn source_root(artifact: &Artifact) -> Result<PathBuf> {
    match artifact {
        Artifact::LocalAudit { descriptor, .. } => Ok(descriptor.directory.clone()),
        Artifact::Service { database, .. } | Artifact::Receiver { database, .. } => database
            .parent()
            .map(Path::to_owned)
            .ok_or("invalid captured component root"),
    }
}
fn outside(path: &Path, roots: &[PathBuf]) -> Result<PathBuf> {
    if !successor_layout::absolute_clean(path)
        || path.as_os_str().len() > 4096
        || path.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err("successor settings paths must be clean absolute paths");
    }
    // Planned parent directories may be absent. Resolve their existing prefix
    // without opening a private credential or socket leaf.
    let mut probe = path.parent().ok_or("invalid planned successor path")?;
    let mut suffix = Vec::new();
    let resolved = loop {
        match probe.canonicalize() {
            Ok(mut parent) => {
                for name in suffix.iter().rev() {
                    parent.push(name);
                }
                parent.push(
                    path.file_name()
                        .ok_or("invalid planned successor filename")?,
                );
                break parent;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                suffix.push(
                    probe
                        .file_name()
                        .ok_or("planned successor path has no existing ancestor")?
                        .to_owned(),
                );
                probe = probe.parent().ok_or("invalid planned successor ancestor")?;
            }
            Err(_) => return Err("planned successor parent metadata unavailable"),
        }
    };
    if roots
        .iter()
        .any(|root| path.starts_with(root) || resolved.starts_with(root))
    {
        return Err(
            "successor settings, sockets and credentials must remain outside lifecycle data roots",
        );
    }
    Ok(resolved)
}
fn socket_path(path: &Path, roots: &[PathBuf]) -> Result<()> {
    let resolved = outside(path, roots)?;
    for candidate in [path, resolved.as_path()] {
        std::os::unix::net::SocketAddr::from_pathname(candidate)
            .map_err(|_| "successor sockets must fit supported local socket paths")?;
    }
    Ok(())
}

struct Images {
    root: PathBuf,
    files: BTreeMap<String, Vec<u8>>,
    external: BTreeMap<PathBuf, ExternalPublicFile>,
}
impl Images {
    fn add(&mut self, name: String, bytes: Vec<u8>) -> Result<PathBuf> {
        if name == MANIFEST || name.contains('/') || bytes.len() as u64 > BOUND {
            return Err("invalid generated settings file");
        }
        match self.files.get(&name) {
            Some(previous) if previous != &bytes => {
                return Err("generated settings filename conflict")
            }
            Some(_) => {}
            None => {
                self.files.insert(name.clone(), bytes);
            }
        }
        if self.files.len() > MAX_FILES
            || self.files.values().map(|b| b.len() as u64).sum::<u64>() > BOUND
        {
            return Err("generated settings exceed file or byte bounds");
        }
        Ok(self.root.join(name))
    }
    fn public(&mut self, sources: &mut Sources, source: &Path) -> Result<PathBuf> {
        let bytes = sources.captured_bytes(source, 262144)?;
        self.add(
            format!("public-{}.bin", crate::identity::fingerprint(&bytes)),
            bytes,
        )
    }
    fn copy_field(&mut self, sources: &mut Sources, value: &mut Value, key: &str) -> Result<()> {
        let path = self.public(sources, &field(value, key)?)?;
        set(value, key, &path)
    }
    fn machine(
        &mut self,
        sources: &mut Sources,
        value: &mut Value,
        trust: &BTreeMap<String, PathBuf>,
        credential: &Path,
    ) -> Result<()> {
        let scope = value
            .get("scope")
            .and_then(Value::as_str)
            .ok_or("captured machine scope missing")?;
        let document = trust
            .get(scope)
            .ok_or("captured machine scope not prepared")?
            .clone();
        set(value, "trusted_keys_file", &document)?;
        set(value, "secret_key_file", credential)?;
        self.copy_field(sources, value, "audit_recipient_file")
    }
    fn pin(&self, file: PathBuf) -> Result<installation::ConfigurationPin> {
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid generated settings filename")?;
        Ok(installation::ConfigurationPin {
            sha384: crate::identity::fingerprint(
                self.files
                    .get(name)
                    .ok_or("generated settings bytes unavailable")?,
            ),
            file,
        })
    }
}

fn compile(
    original: &Installation,
    prepared: &Prepared,
    report: &InstallationReport,
    context: &Context,
    captured: &mut Sources,
    request: &Request,
    root: &Path,
) -> Result<(Images, Installation)> {
    if request.version != VERSION
        || request.credentials.is_empty()
        || request.credentials.len() > 32
    {
        return Err("invalid successor credential-reference request bounds");
    }
    let mut roots = report
        .derived_plan
        .artifacts
        .iter()
        .map(source_root)
        .collect::<Result<Vec<_>>>()?;
    roots.push(prepared.draft.permit.plan.capture.plan.root.clone());
    roots.extend(
        prepared
            .draft
            .evidence
            .components
            .iter()
            .map(|c| c.directory.path.clone()),
    );
    let aliases = roots
        .iter()
        .filter_map(|r| r.canonicalize().ok())
        .collect::<Vec<_>>();
    roots.extend(aliases);
    outside(root, &roots)?;
    roots.push(root.to_owned());
    let expected: BTreeSet<_> = report
        .derived_plan
        .artifacts
        .iter()
        .filter(|a| !matches!(a, Artifact::LocalAudit { .. }))
        .map(Component::artifact)
        .collect();
    let mut references = BTreeMap::new();
    for reference in &request.credentials {
        if !expected.contains(&reference.component)
            || references
                .insert(reference.component.clone(), reference)
                .is_some()
        {
            return Err("successor credential request repeats or names an unprepared component");
        }
        for path in std::iter::once(&reference.signing_key_file)
            .chain(reference.socket.iter())
            .chain(reference.operator_socket.iter())
            .chain(reference.raft_private_key_file.iter())
            .chain(reference.publisher_private_key_file.iter())
            .chain(reference.receiver_private_key_file.iter())
        {
            outside(path, &roots)?;
        }
        for socket in reference
            .socket
            .iter()
            .chain(reference.operator_socket.iter())
        {
            socket_path(socket, &roots)?;
        }
    }
    if references.len() != expected.len() {
        return Err("successor credential references must cover every service and receiver");
    }
    let mut images = Images {
        root: root.to_owned(),
        files: BTreeMap::new(),
        external: BTreeMap::new(),
    };
    let mut trust = BTreeMap::new();
    let mut scopes = Vec::new();
    for (index, scope) in prepared
        .draft
        .permit
        .plan
        .capture
        .plan
        .scopes
        .iter()
        .enumerate()
    {
        let bundle = scope
            .successor
            .as_ref()
            .ok_or("successor settings require a complete successor bundle")?;
        let document = &bundle
            .transitions
            .last()
            .ok_or("successor bundle lacks transition")?
            .next;
        let public = images.add(format!("scope-{index}.trust.json"), json(document)?)?;
        trust.insert(scope.scope.clone(), public);
        let bundle_file = images.add(
            format!("scope-{index}.bundle.json"),
            bundle.encode(&scope.original_anchor_sha384)?,
        )?;
        scopes.push(Scope {
            bundle_file,
            original_anchor_sha384: scope.original_anchor_sha384.clone(),
            successor_bundle_file: None,
            recipient_id: scope.recipient_id.clone(),
        });
    }
    let output = |kind: Kind, scope: &str, node: u64| -> Result<PathBuf> {
        prepared
            .draft
            .evidence
            .components
            .iter()
            .find(|c| {
                c.component.kind == kind
                    && c.component.scope == scope
                    && c.component.node_id == node
            })
            .map(|c| c.directory.path.clone())
            .ok_or("generated component has no exact prepared output")
    };
    let mut services = Vec::new();
    let mut receivers = Vec::new();
    for (index, pin) in original.services.iter().enumerate() {
        let mut service = captured_json(captured, &pin.file)?;
        let scope = service["integrity"]["scope"]
            .as_str()
            .ok_or("captured service scope missing")?
            .to_owned();
        let node = service["integrity"]["node_id"]
            .as_u64()
            .ok_or("captured service node missing")?;
        let reference = references
            .get(&Component {
                kind: Kind::Service,
                scope: scope.clone(),
                node_id: node,
            })
            .ok_or("service credential reference missing")?;
        if reference.receiver_private_key_file.is_some()
            || reference.socket.is_none()
            || reference.operator_socket.is_none()
            || reference.socket == reference.operator_socket
        {
            return Err(
                "service requires distinct successor sockets and appropriate credential roles",
            );
        }
        let directory = output(Kind::Service, &scope, node)?;
        set(&mut service, "database", &directory.join("store.sqlite"))?;
        set(
            &mut service,
            "socket",
            reference.socket.as_ref().ok_or("missing service socket")?,
        )?;
        set(
            &mut service,
            "operator_socket",
            reference
                .operator_socket
                .as_ref()
                .ok_or("missing operator socket")?,
        )?;
        images.machine(
            captured,
            &mut service["integrity"],
            &trust,
            &reference.signing_key_file,
        )?;
        images.copy_field(captured, &mut service, "identity_file")?;
        for (path, expected_hash) in &context
            .expectations
            .services
            .get(&(scope.clone(), node))
            .ok_or("captured service policy missing")?
            .identity_dependencies
        {
            let content_file = images.public(captured, path)?;
            let bytes = captured.captured_bytes(path, 262144)?;
            if crate::identity::fingerprint(&bytes) != *expected_hash {
                return Err("captured identity dependency changed");
            }
            images.external.insert(
                path.clone(),
                ExternalPublicFile {
                    logical_path: path.clone(),
                    content_file,
                    bytes: bytes.len() as u64,
                    sha384: expected_hash.clone(),
                },
            );
        }
        if let Some(path) = optional(&service, "audit_delivery_file")? {
            let mut publisher = captured_json(captured, &path)?;
            let receiver_scope = publisher["receiver"]["scope"]
                .as_str()
                .ok_or("captured publisher scope missing")?
                .to_owned();
            set(
                &mut publisher["receiver"],
                "trusted_keys_file",
                trust
                    .get(&receiver_scope)
                    .ok_or("publisher successor scope missing")?,
            )?;
            for key in ["server_ca_file", "certificate_file"] {
                images.copy_field(captured, &mut publisher["transport"], key)?;
            }
            set(
                &mut publisher["transport"],
                "private_key_file",
                reference
                    .publisher_private_key_file
                    .as_ref()
                    .ok_or("publisher successor TLS credential reference required")?,
            )?;
            let file = images.add(format!("service-{index}.publisher.json"), json(&publisher)?)?;
            set(&mut service, "audit_delivery_file", &file)?;
        } else if reference.publisher_private_key_file.is_some() {
            return Err("unexpected publisher credential reference");
        }
        if let Some(path) = optional(&service, "local_audit_file")? {
            let mut descriptor = captured_json(captured, &path)?;
            set(
                &mut descriptor,
                "directory",
                &output(Kind::LocalAudit, &scope, node)?,
            )?;
            let file = images.add(format!("service-{index}.local.json"), json(&descriptor)?)?;
            set(&mut service, "local_audit_file", &file)?;
        }
        if !service["cluster"].is_null() {
            set(&mut service["cluster"], "directory", &directory)?;
            for key in ["certificate_file", "ca_file"] {
                images.copy_field(captured, &mut service["cluster"], key)?;
            }
            set(
                &mut service["cluster"],
                "private_key_file",
                reference
                    .raft_private_key_file
                    .as_ref()
                    .ok_or("Raft successor TLS credential reference required")?,
            )?;
        } else if reference.raft_private_key_file.is_some() {
            return Err("unexpected Raft credential reference");
        }
        let file = images.add(format!("service-{index}.json"), json(&service)?)?;
        services.push(images.pin(file)?);
    }
    for (index, pin) in original.receivers.iter().enumerate() {
        let mut receiver = captured_json(captured, &pin.file)?;
        let scope = receiver["identity"]["scope"]
            .as_str()
            .ok_or("captured receiver scope missing")?
            .to_owned();
        let node = receiver["identity"]["node_id"]
            .as_u64()
            .ok_or("captured receiver node missing")?;
        let reference = references
            .get(&Component {
                kind: Kind::Receiver,
                scope: scope.clone(),
                node_id: node,
            })
            .ok_or("receiver credential reference missing")?;
        if reference.socket.is_some()
            || reference.operator_socket.is_some()
            || reference.raft_private_key_file.is_some()
            || reference.publisher_private_key_file.is_some()
        {
            return Err("unexpected receiver credential roles");
        }
        set(
            &mut receiver,
            "database",
            &output(Kind::Receiver, &scope, node)?.join("archive.sqlite"),
        )?;
        images.machine(
            captured,
            &mut receiver["identity"],
            &trust,
            &reference.signing_key_file,
        )?;
        let producer_scope = receiver["producers"]["scope"]
            .as_str()
            .ok_or("captured producer scope missing")?
            .to_owned();
        set(
            &mut receiver["producers"],
            "trusted_keys_file",
            trust
                .get(&producer_scope)
                .ok_or("producer successor scope missing")?,
        )?;
        for key in ["certificate_file", "client_ca_file"] {
            images.copy_field(captured, &mut receiver["transport"], key)?;
        }
        set(
            &mut receiver["transport"],
            "private_key_file",
            reference
                .receiver_private_key_file
                .as_ref()
                .ok_or("receiver successor TLS credential reference required")?,
        )?;
        let file = images.add(format!("receiver-{index}.json"), json(&receiver)?)?;
        receivers.push(images.pin(file)?);
    }
    let installation = Installation {
        version: 2,
        scopes,
        services,
        receivers,
    };
    images.add(INSTALLATION.into(), json(&installation)?)?;
    Ok((images, installation))
}

impl Prepared {
    pub fn generate_successor_configuration(
        &self,
        original: &Installation,
        expected: &str,
        request: &Request,
        requested_root: &Path,
    ) -> Result<Generated> {
        if !staging::canonical_hash(expected) || self.fingerprint()? != expected {
            return Err("configuration generation preparation differs from independent pin");
        }
        let (parent, parent_binding) =
            staging::parent(requested_root.parent().ok_or("invalid settings parent")?)?;
        let root = parent_binding.path.join(
            requested_root
                .file_name()
                .ok_or("invalid settings directory name")?,
        );
        quiescence::prepared_graph_with_outputs(original, self, |report, context, captured, _| {
            let (images, _) = compile(original, self, report, context, captured, request, &root)?;
            let name = staging::root_name(&root, &parent_binding)?;
            let exists = match std::fs::symlink_metadata(&root) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => return Err("settings output directory unavailable"),
            };
            if !exists {
                rustix::fs::mkdirat(&parent, &name, Mode::RUSR | Mode::WUSR | Mode::XUSR)
                    .map_err(|_| "refusing existing or unavailable settings output directory")?;
            }
            let directory = staging::open_at(&parent, &name, true)?;
            let metadata = directory
                .metadata()
                .map_err(|_| "settings directory metadata unavailable")?;
            if metadata.uid() != rustix::process::geteuid().as_raw()
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err("settings output directory custody invalid");
            }
            let binding = staging::Parent {
                path: root.clone(),
                device: metadata.dev(),
                inode: metadata.ino(),
                uid: metadata.uid(),
            };
            let manifest = Manifest {
                version: VERSION,
                prepared_sha384: expected.into(),
                request_sha384: witness::digest(request)?,
                directory: binding,
                files: images
                    .files
                    .iter()
                    .map(|(name, bytes)| GeneratedFile {
                        name: name.clone(),
                        bytes: bytes.len() as u64,
                        sha384: crate::identity::fingerprint(bytes),
                    })
                    .collect(),
                external_public_files: images.external.values().cloned().collect(),
            };
            let manifest_bytes = json(&manifest)?;
            if exists {
                let saved: Manifest =
                    serde_json::from_slice(&staging::bounded(&directory, MANIFEST, BOUND)?)
                        .map_err(|_| "incomplete or conflicting settings output manifest")?;
                if saved != manifest {
                    return Err("existing settings output differs from exact generation request");
                }
            } else {
                for (name, bytes) in &images.files {
                    staging::write_new(&directory, name, bytes)?;
                }
                staging::write_new(&directory, MANIFEST, &manifest_bytes)?;
            }
            let names = std::fs::read_dir(&root)
                .map_err(|_| "settings output inventory unavailable")?
                .take(MAX_FILES + 2)
                .map(|e| {
                    e.map(|e| e.file_name())
                        .map_err(|_| "settings output inventory failed")
                })
                .collect::<Result<BTreeSet<_>>>()?;
            let expected_names: BTreeSet<_> = images
                .files
                .keys()
                .map(std::ffi::OsString::from)
                .chain(std::iter::once(std::ffi::OsString::from(MANIFEST)))
                .collect();
            if names != expected_names {
                return Err("settings output has unknown or missing files");
            }
            for (name, bytes) in images
                .files
                .iter()
                .chain(std::iter::once((&MANIFEST.to_owned(), &manifest_bytes)))
            {
                if staging::bounded(&directory, name, BOUND)? != *bytes {
                    return Err("generated settings bytes changed");
                }
                staging::open_at(
                    &directory,
                    &staging::cstr(std::ffi::OsStr::new(name))?,
                    false,
                )?
                .sync_all()
                .map_err(|_| "settings file durability uncertain")?;
            }
            directory
                .sync_all()
                .and_then(|_| parent.sync_all())
                .map_err(|_| "settings directory durability uncertain")?;
            let linked = staging::open_at(&parent, &name, true)?
                .metadata()
                .map_err(|_| "settings directory disappeared")?;
            let held = directory
                .metadata()
                .map_err(|_| "settings directory metadata unavailable")?;
            if metadata.dev() != held.dev()
                || metadata.ino() != held.ino()
                || !same_file(&held, &linked)
                || held.uid() != metadata.uid()
                || held.permissions().mode() & 0o077 != 0
                || staging::parent(&parent_binding.path)?.1 != parent_binding
            {
                return Err("settings output directory custody changed");
            }
            Ok(Generated {
                result: "successor_public_configuration_generated_not_checked_or_ready",
                prepared_sha384: expected.into(),
                manifest_sha384: crate::identity::fingerprint(&manifest_bytes),
                installation: root.join(INSTALLATION),
                external_public_files: manifest.external_public_files,
                reconciled_existing: exists,
                configuration_generated: true,
                public_configuration_checked: false,
                private_credentials_verified: false,
                ready: false,
                activated: false,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn socket_paths_reject_oversized_declared_and_resolved_names_without_creating_leaves() {
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let short = root.path().join("api.sock");
        assert!(socket_path(&short, &[]).is_ok());
        assert!(!short.exists());
        let long = root.path().join("x".repeat(256));
        assert_eq!(
            socket_path(&long, &[]).err(),
            Some("successor sockets must fit supported local socket paths")
        );
        assert!(!long.exists());
        let long_parent = root.path().join("p".repeat(120));
        std::fs::create_dir(&long_parent).unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&long_parent, &alias).unwrap();
        let planned = alias.join("future/api.sock");
        assert!(std::os::unix::net::SocketAddr::from_pathname(&planned).is_ok());
        assert_eq!(
            socket_path(&planned, &[]).err(),
            Some("successor sockets must fit supported local socket paths")
        );
        assert!(!long_parent.join("future").exists());
    }
    #[test]
    fn planned_private_paths_cannot_alias_a_future_public_bundle() {
        let root = tempfile::tempdir().unwrap();
        let alias = root.path().join("alias");
        let public = root.path().join("public");
        std::fs::create_dir(&public).unwrap();
        std::os::unix::fs::symlink(&public, &alias).unwrap();
        let forbidden = public.canonicalize().unwrap().join("future");
        assert!(outside(
            &alias.join("future/private/key.json"),
            std::slice::from_ref(&forbidden)
        )
        .is_err());
        assert!(outside(&root.path().join("other/private/key.json"), &[forbidden]).is_ok());
        assert!(outside(Path::new("relative/key.json"), &[]).is_err());
        assert!(outside(Path::new("/planned/key\0.json"), &[]).is_err());
    }
}
