//! TLS 1.3 transport for bounded delivery frames. Receipt authentication remains
//! separate from certificate authentication. This does not implement a source outbox.
use crate::{
    audit_delivery::{Acknowledgement, DeliveryRequest, MAX_ACK_BYTES, MAX_REQUEST_BYTES},
    audit_receiver::{Limits, Receiver},
    integrity::{Identity, Trust, VerificationConfig},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    io::BufReader,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, OwnedSemaphorePermit, Semaphore},
    task::{JoinHandle, JoinSet},
    time::{timeout_at, Instant},
};
use tokio_rustls::{
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    },
    TlsAcceptor, TlsConnector,
};
type Result<T> = std::result::Result<T, &'static str>;
const ALPN: &[u8] = b"keyloom-audit/1";
const MAGIC: &[u8; 4] = b"KLA1";
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCertificate {
    pub node_id: u64,
    pub sha384: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub certificate_file: PathBuf,
    pub private_key_file: PathBuf,
    pub client_ca_file: PathBuf,
    pub clients: Vec<ClientCertificate>,
    pub max_connections: usize,
    pub timeout_ms: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub address: SocketAddr,
    pub server_name: String,
    pub server_ca_file: PathBuf,
    pub server_sha384: Vec<String>,
    pub certificate_file: PathBuf,
    pub private_key_file: PathBuf,
    pub timeout_ms: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiverConfiguration {
    pub database: PathBuf,
    pub identity: crate::integrity::Config,
    pub producers: VerificationConfig,
    pub limits: Limits,
    #[serde(default)]
    pub retention: Option<crate::audit_retention::Retention>,
    pub transport: ServerConfig,
}
impl ReceiverConfiguration {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = crate::integrity::read_file(path, false)?;
        if bytes.len() > 65536 {
            return Err("audit receiver configuration exceeds bounds");
        }
        serde_json::from_slice(&bytes).map_err(|_| "invalid audit receiver configuration")
    }
}
fn pins(values: &[String]) -> Result<BTreeSet<String>> {
    if values.is_empty() || values.len() > 4 {
        return Err("invalid audit TLS pin count");
    }
    let mut result = BTreeSet::new();
    for value in values {
        if value.len() != 96
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !result.insert(value.clone())
        {
            return Err("audit TLS pins must be unique canonical SHA-384 fingerprints");
        }
    }
    Ok(result)
}
fn deadline_ms(value: u64) -> Result<Duration> {
    if !(1..=60000).contains(&value) {
        return Err("invalid audit transport deadline");
    }
    Ok(Duration::from_millis(value))
}
pub(crate) fn validate_public_client_config(config: &ClientConfig) -> Result<()> {
    if config.address.port() == 0 || config.server_name.len() > 253 {
        return Err("invalid audit receiver address or server name");
    }
    deadline_ms(config.timeout_ms)?;
    pins(&config.server_sha384)?;
    ServerName::try_from(config.server_name.clone())
        .map_err(|_| "invalid audit receiver server name")?;
    Ok(())
}
pub(crate) fn validate_public_server_config(
    config: &ServerConfig,
    source_nodes: &BTreeSet<u64>,
) -> Result<BTreeMap<String, u64>> {
    deadline_ms(config.timeout_ms)?;
    if !(1..=128).contains(&config.max_connections)
        || config.clients.is_empty()
        || config.clients.len() > 64
    {
        return Err("invalid audit receiver connection or client bounds");
    }
    let mut client_pins = BTreeMap::new();
    let mut nodes = BTreeSet::new();
    for client in &config.clients {
        if client.node_id == 0 || !nodes.insert(client.node_id) {
            return Err("invalid or repeated audit TLS node identity");
        }
        for pin in pins(&client.sha384)? {
            if client_pins.insert(pin, client.node_id).is_some() {
                return Err("audit TLS certificate shared by multiple node entries");
            }
        }
    }
    if nodes != *source_nodes {
        return Err("audit TLS roster differs from current producer trust");
    }
    Ok(client_pins)
}
fn read_material(path: &Path, private: bool) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let bytes = crate::integrity::read_file(path, private)?;
    if bytes.len() > 65536 {
        return Err("audit TLS material exceeds bounds");
    }
    Ok(bytes)
}
fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    certificates_bytes(&read_material(path, false)?)
}
fn certificates_bytes(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    if bytes.len() > 65536 {
        return Err("audit TLS material exceeds bounds");
    }
    let mut values = Vec::new();
    for item in rustls_pemfile::read_all(&mut BufReader::new(bytes)) {
        match item.map_err(|_| "invalid audit TLS certificates")? {
            rustls_pemfile::Item::X509Certificate(certificate) => values.push(certificate),
            _ => return Err("audit public TLS files must contain only certificates"),
        }
    }
    if values.is_empty() || values.len() > 8 {
        return Err("invalid audit TLS certificate chain length");
    }
    Ok(values)
}
pub(crate) fn public_certificate_fingerprints(bytes: &[u8]) -> Result<Vec<String>> {
    certificates_bytes(bytes)?
        .iter()
        .map(|certificate| {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(certificate.clone())
                .map_err(|_| "invalid public TLS certificate")?;
            Ok(crate::identity::fingerprint(certificate.as_ref()))
        })
        .collect()
}
fn key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let bytes = read_material(path, true)?;
    rustls_pemfile::private_key(&mut BufReader::new(bytes.as_slice()))
        .map_err(|_| "invalid audit TLS private key")?
        .ok_or("missing audit TLS private key")
}
fn roots(path: &Path) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in certificates(path)? {
        roots.add(certificate).map_err(|_| "invalid audit TLS CA")?;
    }
    Ok(roots)
}
fn server_tls(config: &ServerConfig) -> Result<TlsAcceptor> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots(&config.client_ca_file)?),
        provider.clone(),
    )
    .build()
    .map_err(|_| "invalid audit client certificate trust")?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "invalid audit TLS version")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            certificates(&config.certificate_file)?,
            key(&config.private_key_file)?,
        )
        .map_err(|_| "invalid audit server certificate or key")?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0;
    tls.send_tls13_tickets = 0;
    tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(TlsAcceptor::from(Arc::new(tls)))
}
fn client_tls(config: &ClientConfig) -> Result<TlsConnector> {
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| "invalid audit TLS version")?
    .with_root_certificates(roots(&config.server_ca_file)?)
    .with_client_auth_cert(
        certificates(&config.certificate_file)?,
        key(&config.private_key_file)?,
    )
    .map_err(|_| "invalid audit client certificate or key")?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false;
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(TlsConnector::from(Arc::new(tls)))
}
/// Load the runtime credential pair without creating a listener or connection.
pub(crate) fn verify_local_server_credentials(config: &ServerConfig) -> Result<()> {
    server_tls(config).map(|_| ())
}
pub(crate) fn verify_local_client_credentials(config: &ClientConfig) -> Result<()> {
    client_tls(config).map(|_| ())
}
#[derive(Clone, Copy)]
enum Failure {
    Declined(crate::audit_rejection::Reason),
    Rejected,
    TimedOut,
}
async fn within<T>(
    deadline: Instant,
    future: impl Future<Output = std::result::Result<T, Failure>>,
) -> std::result::Result<T, Failure> {
    if Instant::now() >= deadline {
        return Err(Failure::TimedOut);
    }
    timeout_at(deadline, future)
        .await
        .map_err(|_| Failure::TimedOut)?
}
async fn read_frame<R: AsyncRead + Unpin>(
    io: &mut R,
    limit: usize,
) -> std::result::Result<Vec<u8>, Failure> {
    let mut magic = [0u8; 4];
    io.read_exact(&mut magic)
        .await
        .map_err(|_| Failure::Rejected)?;
    if &magic != MAGIC {
        return Err(Failure::Rejected);
    }
    let size = io.read_u32().await.map_err(|_| Failure::Rejected)? as usize;
    if size == 0 || size > limit {
        return Err(Failure::Rejected);
    }
    let mut bytes = vec![0; size];
    io.read_exact(&mut bytes)
        .await
        .map_err(|_| Failure::Rejected)?;
    Ok(bytes)
}
async fn write_frame<W: AsyncWrite + Unpin>(
    io: &mut W,
    bytes: &[u8],
    limit: usize,
) -> std::result::Result<(), Failure> {
    if bytes.is_empty() || bytes.len() > limit {
        return Err(Failure::Rejected);
    }
    io.write_all(MAGIC).await.map_err(|_| Failure::Rejected)?;
    io.write_u32(bytes.len() as u32)
        .await
        .map_err(|_| Failure::Rejected)?;
    io.write_all(bytes).await.map_err(|_| Failure::Rejected)?;
    io.flush().await.map_err(|_| Failure::Rejected)
}
pub struct Client {
    config: ClientConfig,
    tls: TlsConnector,
    pins: BTreeSet<String>,
    name: ServerName<'static>,
    timeout: Duration,
    source: Arc<Identity>,
    receiver: Trust,
}
impl Client {
    pub fn new(config: ClientConfig, source: Arc<Identity>, receiver: Trust) -> Result<Self> {
        validate_public_client_config(&config)?;
        if config.address.port() == 0
            || config.server_name.len() > 253
            || source.scope() == receiver.scope()
            || source.verifier().shares_keys_with(&receiver)
        {
            return Err("audit sender and receiver identity configuration invalid");
        }
        let timeout = deadline_ms(config.timeout_ms)?;
        let pins = pins(&config.server_sha384)?;
        let name = ServerName::try_from(config.server_name.clone())
            .map_err(|_| "invalid audit receiver server name")?;
        let tls = client_tls(&config)?;
        Ok(Self {
            config,
            tls,
            pins,
            name,
            timeout,
            source,
            receiver,
        })
    }
    pub async fn deliver(
        &self,
        request: &DeliveryRequest,
        expected_database_id: Option<&str>,
    ) -> Result<Acknowledgement> {
        self.deliver_with_event_trust(request, self.source.verifier(), expected_database_id)
            .await
    }
    pub(crate) async fn deliver_with_event_trust(
        &self,
        request: &DeliveryRequest,
        event_trust: &Trust,
        expected_database_id: Option<&str>,
    ) -> Result<Acknowledgement> {
        let deadline = Instant::now() + self.timeout;
        request.verify_with_event_trust(
            self.source.verifier(),
            event_trust,
            self.source.audit_recipient().id(),
            crate::identity::now(),
        )?;
        if request.proof.node_id != self.source.node_id() {
            return Err("audit delivery sender differs from configured node");
        }
        let bytes = request.encode()?;
        let outcome = within(deadline, async {
            let tcp = TcpStream::connect(self.config.address)
                .await
                .map_err(|_| Failure::Rejected)?;
            let mut tls = self
                .tls
                .connect(self.name.clone(), tcp)
                .await
                .map_err(|_| Failure::Rejected)?;
            let connection = tls.get_ref().1;
            let leaf = connection
                .peer_certificates()
                .and_then(|values| values.first())
                .ok_or(Failure::Rejected)?;
            if connection.alpn_protocol() != Some(ALPN)
                || !self
                    .pins
                    .contains(&crate::identity::fingerprint(leaf.as_ref()))
            {
                return Err(Failure::Rejected);
            }
            // No application bytes are sent before CA/name/leaf-pin verification.
            if Instant::now() >= deadline {
                return Err(Failure::TimedOut);
            }
            write_frame(&mut tls, &bytes, MAX_REQUEST_BYTES).await?;
            let bytes = read_frame(&mut tls, MAX_ACK_BYTES).await?;
            let receipt = match Acknowledgement::parse(&bytes) {
                Ok(receipt) => receipt,
                Err(_) => {
                    let reply = crate::audit_rejection::Rejection::parse(&bytes)
                        .map_err(|_| Failure::Rejected)?;
                    reply
                        .verify(&self.receiver, request, expected_database_id)
                        .map_err(|_| Failure::Rejected)?;
                    return Err(Failure::Declined(reply.reason));
                }
            };
            receipt
                .verify_for(&self.receiver, request, expected_database_id)
                .map_err(|_| Failure::Rejected)?;
            if Instant::now() >= deadline {
                return Err(Failure::TimedOut);
            }
            Ok(receipt)
        })
        .await;
        outcome.map_err(|error| match error {
            Failure::TimedOut => "audit delivery deadline exceeded",
            Failure::Rejected => "audit delivery failed or receipt rejected",
            Failure::Declined(reason) => reason.message(),
        })
    }
}
#[derive(Default)]
struct Metrics {
    accepted: AtomicU64,
    rejected: AtomicU64,
    failed: AtomicU64,
    timeouts: AtomicU64,
    durable: AtomicU64,
    written: AtomicU64,
}
fn increment(counter: &AtomicU64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(1))
    });
}
#[derive(Clone, Debug, Serialize)]
pub struct Statistics {
    pub accepted_connections: u64,
    pub rejected_connections: u64,
    pub failed_requests: u64,
    pub timed_out_connections: u64,
    pub durable_receipts: u64,
    pub responses_written: u64,
    pub active_connections: usize,
}
pub struct Server {
    address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<()>>>,
    metrics: Arc<Metrics>,
    permits: Arc<Semaphore>,
    maximum: usize,
    archive: Arc<Mutex<Receiver>>,
    status_permit: Arc<Semaphore>,
}
impl Server {
    pub async fn bind(config: ServerConfig, mut archive: Receiver) -> Result<Self> {
        let deadline = deadline_ms(config.timeout_ms)?;
        let client_pins = validate_public_server_config(&config, &archive.source_nodes())?;
        let tls = server_tls(&config)?;
        let archive = tokio::task::spawn_blocking(move || {
            archive.statistics()?;
            Ok::<_, &'static str>(archive)
        })
        .await
        .map_err(|_| "audit archive startup worker failed")??;
        let archive = Arc::new(Mutex::new(archive));
        let listener = TcpListener::bind(config.listen)
            .await
            .map_err(|_| "audit receiver listener unavailable")?;
        let address = listener
            .local_addr()
            .map_err(|_| "audit receiver address unavailable")?;
        let permits = Arc::new(Semaphore::new(config.max_connections));
        let metrics = Arc::new(Metrics::default());
        let (stop, mut stopping) = oneshot::channel();
        let task_archive = archive.clone();
        let task_permits = permits.clone();
        let task_metrics = metrics.clone();
        let client_pins = Arc::new(client_pins);
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            let mut result = Ok(());
            loop {
                tokio::select! {
                    _=&mut stopping=>break,
                    _=tasks.join_next(), if !tasks.is_empty()=>{},
                    accepted=listener.accept(), if tasks.len()<config.max_connections=>{
                        let Ok((stream,_))=accepted else {result=Err("audit receiver accept failed");break;};
                        let Ok(permit)=task_permits.clone().try_acquire_owned() else {increment(&task_metrics.rejected);continue;};
                        increment(&task_metrics.accepted);
                        let tls=tls.clone(); let archive=task_archive.clone(); let pins=client_pins.clone(); let metrics=task_metrics.clone();
                        tasks.spawn(async move {
                            if let Err(error)=handle(stream,tls,pins,archive,deadline,permit,metrics.clone()).await {
                                match error {Failure::Rejected|Failure::Declined(_)=>increment(&metrics.failed),Failure::TimedOut=>increment(&metrics.timeouts)}
                            }
                        });
                    }
                }
            }
            drop(listener);
            while tasks.join_next().await.is_some() {}
            // Timed-out blocking jobs retain their permits until they really end.
            let all = task_permits
                .acquire_many(config.max_connections as u32)
                .await
                .map_err(|_| "audit receiver drain failed")?;
            drop(all);
            result
        });
        Ok(Self {
            address,
            stop: Some(stop),
            task: Some(task),
            metrics,
            permits,
            maximum: config.max_connections,
            archive,
            status_permit: Arc::new(Semaphore::new(1)),
        })
    }
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub async fn archive_statistics(&self) -> Result<crate::audit_receiver::Statistics> {
        let permit = self
            .status_permit
            .clone()
            .try_acquire_owned()
            .map_err(|_| "audit archive statistics busy")?;
        let archive = self.archive.clone();
        let work = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            archive
                .try_lock()
                .map_err(|_| "audit archive busy")?
                .statistics()
        });
        tokio::time::timeout(Duration::from_secs(1), work)
            .await
            .map_err(|_| "audit statistics deadline exceeded")?
            .map_err(|_| "audit statistics worker failed")?
    }
    pub fn statistics(&self) -> Statistics {
        Statistics {
            accepted_connections: self.metrics.accepted.load(Ordering::Relaxed),
            rejected_connections: self.metrics.rejected.load(Ordering::Relaxed),
            failed_requests: self.metrics.failed.load(Ordering::Relaxed),
            timed_out_connections: self.metrics.timeouts.load(Ordering::Relaxed),
            durable_receipts: self.metrics.durable.load(Ordering::Relaxed),
            responses_written: self.metrics.written.load(Ordering::Relaxed),
            active_connections: self.maximum - self.permits.available_permits(),
        }
    }
    pub async fn shutdown(mut self) -> Result<Statistics> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.task
            .take()
            .ok_or("audit receiver task missing")?
            .await
            .map_err(|_| "audit receiver task failed")??;
        Ok(self.statistics())
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}
async fn handle(
    tcp: TcpStream,
    tls: TlsAcceptor,
    pins: Arc<BTreeMap<String, u64>>,
    archive: Arc<Mutex<Receiver>>,
    duration: Duration,
    permit: OwnedSemaphorePermit,
    metrics: Arc<Metrics>,
) -> std::result::Result<(), Failure> {
    let deadline = Instant::now() + duration;
    let (mut tls, request) = within(deadline, async {
        let mut tls = tls.accept(tcp).await.map_err(|_| Failure::Rejected)?;
        let connection = tls.get_ref().1;
        let leaf = connection
            .peer_certificates()
            .and_then(|values| values.first())
            .ok_or(Failure::Rejected)?;
        if connection.alpn_protocol() != Some(ALPN) {
            return Err(Failure::Rejected);
        }
        let node = *pins
            .get(&crate::identity::fingerprint(leaf.as_ref()))
            .ok_or(Failure::Rejected)?;
        let bytes = read_frame(&mut tls, MAX_REQUEST_BYTES).await?;
        let request = DeliveryRequest::parse(&bytes).map_err(|_| Failure::Rejected)?;
        if request.proof.node_id != node {
            return Err(Failure::Rejected);
        }
        Ok((tls, request))
    })
    .await?;
    let durable_metrics = metrics.clone();
    let task = tokio::task::spawn_blocking(move || {
        let result = archive
            .lock()
            .map_err(|_| "audit archive unavailable")
            .and_then(|mut store| store.respond(&request));
        if result.as_ref().is_ok_and(|reply| reply.accepted()) {
            increment(&durable_metrics.durable);
        }
        (result, permit)
    });
    let (receipt, _permit) = within(deadline, async {
        task.await.map_err(|_| Failure::Rejected)
    })
    .await?;
    let receipt = receipt.map_err(|_| Failure::Rejected)?;
    let bytes = receipt.encode().map_err(|_| Failure::Rejected)?;
    within(deadline, write_frame(&mut tls, &bytes, MAX_ACK_BYTES)).await?;
    // A written response is not evidence that the source persisted a cursor.
    increment(&metrics.written);
    let _ = within(deadline, async {
        tls.shutdown().await.map_err(|_| Failure::Rejected)
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        audit::{Envelope, Recipient, Stream},
        envelope::StorageCipher,
    };
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    struct Fixture {
        root: tempfile::TempDir,
        database: PathBuf,
        source: Vec<Arc<Identity>>,
        receiver: Arc<Identity>,
    }
    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let recipient = Recipient::generate().unwrap().recipient;
            let source =
                Identity::test_cluster_with_recipient("tls-producers", &[1, 2], recipient.clone());
            let receiver =
                Identity::test_cluster_with_recipient("tls-receiver", &[9], recipient).remove(0);
            let database = root.path().join("archive.sqlite");
            Self {
                root,
                database,
                source,
                receiver,
            }
        }
        fn material(name: &str) -> PathBuf {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(name)
        }
        fn certificate(node: usize) -> PathBuf {
            Self::material(&format!("raft-test-node-{node}.pem"))
        }
        fn pin(node: usize) -> String {
            crate::identity::fingerprint(
                certificates(&Self::certificate(node)).unwrap()[0].as_ref(),
            )
        }
        fn private_key(&self, node: usize) -> PathBuf {
            let path = self.root.path().join(format!("node-{node}.key"));
            if !path.exists() {
                std::fs::copy(Self::material(&format!("raft-test-node-{node}.key")), &path)
                    .unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            path
        }
        fn limits() -> Limits {
            Limits {
                records: 100,
                envelope_bytes: 4 * 1024 * 1024,
            }
        }
        fn archive(&self) -> Receiver {
            Receiver::create(
                &self.database,
                self.receiver.clone(),
                self.source[0].verifier().clone(),
                Self::limits(),
            )
            .unwrap()
        }
        fn server_config(&self) -> ServerConfig {
            ServerConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                certificate_file: Self::certificate(3),
                private_key_file: self.private_key(3),
                client_ca_file: Self::material("raft-test-ca.pem"),
                clients: (1..=2)
                    .map(|node| ClientCertificate {
                        node_id: node as u64,
                        sha384: vec![Self::pin(node)],
                    })
                    .collect(),
                max_connections: 4,
                timeout_ms: 3000,
            }
        }
        fn client_config(&self, address: SocketAddr, certificate: usize) -> ClientConfig {
            ClientConfig {
                address,
                server_name: "localhost".into(),
                server_ca_file: Self::material("raft-test-ca.pem"),
                server_sha384: vec![Self::pin(3)],
                certificate_file: Self::certificate(certificate),
                private_key_file: self.private_key(certificate),
                timeout_ms: 3000,
            }
        }
        fn client(&self, address: SocketAddr) -> Client {
            Client::new(
                self.client_config(address, 1),
                self.source[0].clone(),
                self.receiver.verifier().clone(),
            )
            .unwrap()
        }
        fn request(&self, sequence: u64, cipher: StorageCipher) -> DeliveryRequest {
            let envelope = Envelope::seal(
                &self.source[1],
                self.receiver.audit_recipient(),
                cipher,
                Stream::Replicated,
                sequence,
                &serde_json::json!({"operation":"fixture","caller":"PRIVATE_TLS_AUDIT_ACTOR"}),
            )
            .unwrap();
            DeliveryRequest::new(&self.source[0], envelope, 0).unwrap()
        }
        async fn raw(
            &self,
            address: SocketAddr,
            certificate: usize,
        ) -> tokio_rustls::client::TlsStream<TcpStream> {
            client_tls(&self.client_config(address, certificate))
                .unwrap()
                .connect(
                    ServerName::try_from("localhost".to_owned()).unwrap(),
                    TcpStream::connect(address).await.unwrap(),
                )
                .await
                .unwrap()
        }
        fn records(&self) -> u64 {
            Receiver::open(
                &self.database,
                self.receiver.clone(),
                self.source[0].verifier().clone(),
                Self::limits(),
            )
            .unwrap()
            .statistics()
            .unwrap()
            .records
        }
    }
    async fn until(mut predicate: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !predicate() {
            assert!(Instant::now() < deadline, "transport condition timed out");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retained_archive_prunes_over_tls_and_authenticates_old_history_declines() {
        for cipher in [StorageCipher::default(), StorageCipher::Aes256Gcm] {
            let fixture = Fixture::new();
            let limits = Limits {
                records: 3,
                envelope_bytes: 1024 * 1024,
            };
            let policy = crate::audit_retention::Retention {
                version: 1,
                max_prune_records: 16,
                streams: vec![crate::audit_retention::StreamPolicy {
                    stream: Stream::Replicated,
                    node: 0,
                    first_sequence: 1,
                }],
            };
            let archive = Receiver::create_with_retention(
                &fixture.database,
                fixture.receiver.clone(),
                fixture.source[0].verifier().clone(),
                limits,
                Some(policy.clone()),
            )
            .unwrap();
            let config = fixture.server_config();
            let server = Server::bind(config.clone(), archive).await.unwrap();
            let client = fixture.client(server.address());
            let first = fixture.request(1, cipher);
            let receipt = client.deliver(&first, None).await.unwrap();
            let database = receipt.receiver_database_id;
            for sequence in 2..=12 {
                assert_eq!(
                    client
                        .deliver(&fixture.request(sequence, cipher), Some(&database))
                        .await
                        .unwrap()
                        .record_index,
                    sequence
                );
            }
            let old = DeliveryRequest::new(&fixture.source[0], first.envelope, 12).unwrap();
            assert_eq!(
                client.deliver(&old, Some(&database)).await.err().unwrap(),
                crate::audit_rejection::Reason::HistoryPruned.message()
            );
            let held = server.status_permit.clone().try_acquire_owned().unwrap();
            assert!(server.archive_statistics().await.is_err());
            drop(held);
            let stats = server.archive_statistics().await.unwrap();
            assert_eq!(
                (
                    stats.records,
                    stats.allocated,
                    stats.pruned_records,
                    stats.counter
                ),
                (3, 12, 9, 12)
            );
            assert_eq!(server.statistics().durable_receipts, 12);
            server.shutdown().await.unwrap();
            let archive = Receiver::open_with_retention(
                &fixture.database,
                fixture.receiver.clone(),
                fixture.source[0].verifier().clone(),
                limits,
                Some(policy),
            )
            .unwrap();
            let server = Server::bind(config, archive).await.unwrap();
            assert_eq!(
                fixture
                    .client(server.address())
                    .deliver(&fixture.request(13, cipher), Some(&database))
                    .await
                    .unwrap()
                    .record_index,
                13
            );
            server.shutdown().await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mutual_tls_preserves_exact_receipts_restart_and_retry_for_both_ciphers() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let fixture = Fixture::new();
            let config = fixture.server_config();
            let server = Server::bind(config.clone(), fixture.archive())
                .await
                .unwrap();
            let client = fixture.client(server.address());
            let request = fixture.request(1, cipher);
            let first = client.deliver(&request, None).await.unwrap();
            assert_eq!((first.record_index, first.counter), (1, 1));
            assert_eq!(request.proof.node_id, 1);
            assert_eq!(request.envelope.header.node_id, 2);
            let id = first.receiver_database_id;
            let stats = server.shutdown().await.unwrap();
            assert_eq!(
                (
                    stats.durable_receipts,
                    stats.responses_written,
                    stats.active_connections
                ),
                (1, 1, 0)
            );
            let archive = Receiver::open(
                &fixture.database,
                fixture.receiver.clone(),
                fixture.source[0].verifier().clone(),
                Fixture::limits(),
            )
            .unwrap();
            let server = Server::bind(config, archive).await.unwrap();
            let retry =
                DeliveryRequest::new(&fixture.source[0], request.envelope, first.counter).unwrap();
            let receipt = fixture
                .client(server.address())
                .deliver(&retry, Some(&id))
                .await
                .unwrap();
            assert_eq!((receipt.record_index, receipt.counter), (1, 2));
            server.shutdown().await.unwrap();
            assert_eq!(fixture.records(), 1);
            assert!(!std::fs::read(&fixture.database)
                .unwrap()
                .windows(b"PRIVATE_TLS_AUDIT_ACTOR".len())
                .any(|bytes| bytes == b"PRIVATE_TLS_AUDIT_ACTOR"));
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrong_server_name_ca_or_pin_cannot_deliver_application_events() {
        let fixture = Fixture::new();
        let server = Server::bind(fixture.server_config(), fixture.archive())
            .await
            .unwrap();
        for kind in ["name", "ca", "pin"] {
            let mut config = fixture.client_config(server.address(), 1);
            match kind {
                "name" => config.server_name = "different.keyloom.invalid".into(),
                "ca" => config.server_ca_file = Fixture::certificate(1),
                _ => config.server_sha384 = vec!["00".repeat(48)],
            }
            let client = Client::new(
                config,
                fixture.source[0].clone(),
                fixture.receiver.verifier().clone(),
            )
            .unwrap();
            assert!(
                client
                    .deliver(&fixture.request(1, StorageCipher::default()), None)
                    .await
                    .is_err(),
                "accepted wrong {kind}"
            );
        }
        let stats = server.shutdown().await.unwrap();
        assert_eq!(stats.durable_receipts, 0);
        assert_eq!(fixture.records(), 0);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_certificate_and_current_machine_proof_must_bind_the_same_node() {
        let fixture = Fixture::new();
        let server = Server::bind(fixture.server_config(), fixture.archive())
            .await
            .unwrap();
        let wrong_certificate = Client::new(
            fixture.client_config(server.address(), 4),
            fixture.source[0].clone(),
            fixture.receiver.verifier().clone(),
        )
        .unwrap();
        assert!(wrong_certificate
            .deliver(&fixture.request(1, StorageCipher::default()), None)
            .await
            .is_err());
        let envelope = fixture.request(1, StorageCipher::default()).envelope;
        let request = DeliveryRequest::new(&fixture.source[1], envelope, 0).unwrap();
        // This certificate maps to node 1, but the valid application proof is node 2.
        let wrong_binding = Client::new(
            fixture.client_config(server.address(), 1),
            fixture.source[1].clone(),
            fixture.receiver.verifier().clone(),
        )
        .unwrap();
        assert!(wrong_binding.deliver(&request, None).await.is_err());
        assert_eq!(server.shutdown().await.unwrap().durable_receipts, 0);
        assert_eq!(fixture.records(), 0);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_success_is_not_a_valid_receipt_from_an_untrusted_application_receiver() {
        let fixture = Fixture::new();
        let server = Server::bind(fixture.server_config(), fixture.archive())
            .await
            .unwrap();
        let other = Identity::test_cluster("other-receipt-domain", &[7]).remove(0);
        let client = Client::new(
            fixture.client_config(server.address(), 1),
            fixture.source[0].clone(),
            other.verifier().clone(),
        )
        .unwrap();
        assert!(client
            .deliver(&fixture.request(1, StorageCipher::default()), None)
            .await
            .is_err());
        assert_eq!(server.shutdown().await.unwrap().durable_receipts, 1);
        assert_eq!(
            fixture.records(),
            1,
            "sender failure does not prove archive rollback"
        );
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_and_oversized_frames_are_rejected_before_archive_mutation() {
        let fixture = Fixture::new();
        let server = Server::bind(fixture.server_config(), fixture.archive())
            .await
            .unwrap();
        for (magic, size, body) in [
            (*b"NOPE", 0, Vec::new()),
            (*MAGIC, u32::MAX, Vec::new()),
            (*MAGIC, 0, Vec::new()),
            (*MAGIC, 2, b"{}".to_vec()),
        ] {
            let mut tls = fixture.raw(server.address(), 1).await;
            tls.write_all(&magic).await.unwrap();
            tls.write_u32(size).await.unwrap();
            if !body.is_empty() {
                tls.write_all(&body).await.unwrap();
            }
            tls.flush().await.unwrap();
            assert!(within(
                Instant::now() + Duration::from_secs(3),
                read_frame(&mut tls, MAX_ACK_BYTES)
            )
            .await
            .is_err());
        }
        let stats = server.shutdown().await.unwrap();
        assert_eq!(stats.durable_receipts, 0);
        assert_eq!(fixture.records(), 0);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timed_out_archive_work_retains_capacity_and_can_commit_without_claiming_delivery() {
        let fixture = Fixture::new();
        let mut config = fixture.server_config();
        config.max_connections = 1;
        config.timeout_ms = 1000;
        let server = Server::bind(config, fixture.archive()).await.unwrap();
        let archive = server.archive.clone();
        let held_archive = archive.clone();
        let (locked, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let owner = std::thread::spawn(move || {
            let _guard = held_archive.lock().unwrap();
            let _ = locked.send(());
            wait.recv_timeout(Duration::from_secs(10)).unwrap();
        });
        ready.await.unwrap();
        let client = fixture.client(server.address());
        let request = fixture.request(1, StorageCipher::default());
        assert!(client.deliver(&request, None).await.is_err());
        until(|| server.statistics().timed_out_connections == 1).await;
        assert_eq!(
            server.statistics().active_connections,
            1,
            "timed-out blocking work released its budget early"
        );
        assert!(client.deliver(&request, None).await.is_err());
        until(|| server.statistics().rejected_connections > 0).await;
        release.send(()).unwrap();
        owner.join().unwrap();
        until(|| server.statistics().active_connections == 0).await;
        assert_eq!(server.statistics().durable_receipts, 1);
        assert_eq!(server.statistics().responses_written, 0);
        server.shutdown().await.unwrap();
        drop(archive);
        // Keep the injected short deadline for blocked work, then verify
        // durable deduplication after recovery with the normal timeout.
        let recovered = Receiver::open(
            &fixture.database,
            fixture.receiver.clone(),
            fixture.source[0].verifier().clone(),
            Fixture::limits(),
        )
        .unwrap();
        let server = Server::bind(fixture.server_config(), recovered)
            .await
            .unwrap();
        let client = fixture.client(server.address());
        let retry = DeliveryRequest::new(&fixture.source[0], request.envelope, 0).unwrap();
        let receipt = client.deliver(&retry, None).await.unwrap();
        assert_eq!((receipt.record_index, receipt.counter), (1, 2));
        server.shutdown().await.unwrap();
        assert_eq!(fixture.records(), 1);
    }
    #[test]
    fn material_custody_and_independent_receipt_trust_are_required() {
        let fixture = Fixture::new();
        let config = fixture.client_config("127.0.0.1:4444".parse().unwrap(), 1);
        assert!(Client::new(
            config.clone(),
            fixture.source[0].clone(),
            fixture.source[0].verifier().clone()
        )
        .is_err());
        let mut changed = config.clone();
        changed.server_sha384 = vec!["AA".repeat(48)];
        assert!(Client::new(
            changed,
            fixture.source[0].clone(),
            fixture.receiver.verifier().clone()
        )
        .is_err());
        std::fs::set_permissions(
            &config.private_key_file,
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(Client::new(
            config.clone(),
            fixture.source[0].clone(),
            fixture.receiver.verifier().clone()
        )
        .is_err());
        std::fs::set_permissions(
            &config.private_key_file,
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let link = fixture.root.path().join("key-link");
        std::os::unix::fs::symlink(&config.private_key_file, &link).unwrap();
        let mut changed = config;
        changed.private_key_file = link;
        assert!(Client::new(
            changed,
            fixture.source[0].clone(),
            fixture.receiver.verifier().clone()
        )
        .is_err());
        let mixed = fixture.root.path().join("mixed.pem");
        let mut bytes = std::fs::read(Fixture::certificate(1)).unwrap();
        bytes.extend(std::fs::read(fixture.private_key(1)).unwrap());
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&mixed)
            .unwrap();
        std::io::Write::write_all(&mut file, &bytes).unwrap();
        assert!(certificates(&mixed).is_err());
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_valid_application_request_without_a_client_certificate_is_not_admitted() {
        let fixture = Fixture::new();
        let server = Server::bind(fixture.server_config(), fixture.archive())
            .await
            .unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots(&Fixture::material("raft-test-ca.pem")).unwrap())
        .with_no_client_auth();
        config.alpn_protocols = vec![ALPN.to_vec()];
        let tcp = TcpStream::connect(server.address()).await.unwrap();
        if let Ok(mut tls) = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp)
            .await
        {
            let bytes = fixture
                .request(1, StorageCipher::default())
                .encode()
                .unwrap();
            let _ = write_frame(&mut tls, &bytes, MAX_REQUEST_BYTES).await;
            assert!(within(
                Instant::now() + Duration::from_secs(3),
                read_frame(&mut tls, MAX_ACK_BYTES)
            )
            .await
            .is_err());
        }
        assert_eq!(server.shutdown().await.unwrap().durable_receipts, 0);
        assert_eq!(fixture.records(), 0);
    }
}
