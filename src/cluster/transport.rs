use super::{Config, Event, Result};
use crate::denial_audit::{Kind, Plane};
use prost::Message as Proto;
use raft::eraftpb::Message;
use serde::{Deserialize, Serialize};
use std::{
    io::BufReader,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
};
use tokio_rustls::{
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    },
    TlsAcceptor, TlsConnector,
};
mod senders;

pub(super) const MAX_FRAME: usize = 32 * 1024 * 1024;
fn read(path: &std::path::Path, secret: bool) -> Result<Vec<u8>> {
    if !path.is_absolute() {
        return Err("Raft TLS paths must be absolute");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "Raft TLS material unavailable")?;
    let meta = file
        .metadata()
        .map_err(|_| "Raft TLS material unavailable")?;
    if !meta.is_file()
        || meta.len() > 65536
        || meta.permissions().mode() & if secret { 0o077 } else { 0o022 } != 0
    {
        return Err("Raft TLS files require bounded regular files and private key permissions");
    }
    use std::io::Read;
    let mut value = Vec::new();
    file.take(65537)
        .read_to_end(&mut value)
        .map_err(|_| "Raft TLS read failed")?;
    if value.len() > 65536 {
        return Err("Raft TLS material too large");
    }
    Ok(value)
}
#[derive(Clone)]
pub(super) struct Tls {
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
    local_sha384: String,
}
impl Tls {
    pub fn load(config: &Config) -> Result<Self> {
        let certs = rustls_pemfile::certs(&mut BufReader::new(
            read(&config.certificate_file, false)?.as_slice(),
        ))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|_| "invalid Raft certificate")?;
        let fingerprint =
            crate::identity::fingerprint(certs.first().ok_or("missing Raft certificate")?.as_ref());
        if !config
            .peers
            .iter()
            .any(|p| p.id == config.node_id && p.accepts(&fingerprint))
        {
            return Err("Raft local certificate does not match member identity");
        }
        let mut key_bytes = zeroize::Zeroizing::new(read(&config.private_key_file, true)?);
        let key: PrivateKeyDer<'static> =
            rustls_pemfile::private_key(&mut BufReader::new(key_bytes.as_slice()))
                .map_err(|_| "invalid Raft TLS key")?
                .ok_or("missing Raft TLS key")?;
        use zeroize::Zeroize;
        key_bytes.zeroize();
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut BufReader::new(
            read(&config.ca_file, false)?.as_slice(),
        )) {
            roots
                .add(cert.map_err(|_| "invalid Raft CA")?)
                .map_err(|_| "invalid Raft CA")?;
        }
        if roots.is_empty() {
            return Err("missing Raft CA");
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .map_err(|_| "invalid Raft client trust")?;
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "invalid Raft TLS version")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs.clone(), key.clone_key())
        .map_err(|_| "invalid Raft server TLS")?;
        server.alpn_protocols = vec![b"keyloom-raft-v1".to_vec()];
        let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "invalid Raft TLS version")?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|_| "invalid Raft client TLS")?;
        client.alpn_protocols = server.alpn_protocols.clone();
        Ok(Self {
            server: Arc::new(server),
            client: Arc::new(client),
            local_sha384: fingerprint,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    channel: Channel,
    cluster: String,
    manifest: String,
    node: u64,
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Channel {
    Raft,
    Audit,
    KeyPreparation,
    KeyPreparationControl,
    LearnerReadiness,
    Customer,
    ClusterCustody,
}
async fn frame<R: AsyncRead + Unpin>(io: &mut R, max: usize) -> std::io::Result<Vec<u8>> {
    let size = io.read_u32().await? as usize;
    if size == 0 || size > max {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; size];
    io.read_exact(&mut bytes).await?;
    Ok(bytes)
}
async fn write<W: AsyncWrite + Unpin>(io: &mut W, bytes: &[u8]) -> std::io::Result<()> {
    io.write_u32(bytes.len() as u32).await?;
    io.write_all(bytes).await?;
    io.flush().await
}
fn fingerprint(certificates: Option<&[CertificateDer<'_>]>) -> Option<String> {
    certificates
        .and_then(|c| c.first())
        .map(|c| crate::identity::fingerprint(c.as_ref()))
}
struct Packet {
    snapshot: bool,
    authority: Arc<super::peer_authority::View>,
    bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
    destination: u64,
    events: mpsc::Sender<Event>,
    finished: bool,
}
impl Packet {
    fn finish(&mut self, success: bool) {
        if self.finished {
            return;
        }
        self.finished = true;
        if self.snapshot || !success {
            let _ = self.events.try_send(Event::TransportStatus {
                to: self.destination,
                snapshot: self.snapshot,
                success,
            });
        }
    }
}
impl Drop for Packet {
    fn drop(&mut self) {
        self.finish(false);
    }
}
pub(super) struct Controls {
    pub authority: super::peer_authority::Handle,
    pub audit: Arc<super::audit_rpc::Endpoint>,
    pub key_preparation: Arc<super::key_preparation::Endpoint>,
    pub readiness: Option<std::sync::Weak<super::Node>>,
}
pub(super) struct Network {
    authority: super::peer_authority::Handle,
    key_custody: Arc<super::key_preparation::Endpoint>,
    senders: Arc<senders::Pool>,
    budget: Arc<Semaphore>,
    events: mpsc::Sender<Event>,
    key_version: Arc<AtomicU32>,
    observations: Arc<super::audit_rpc::Endpoint>,
}
impl Network {
    pub async fn start(
        config: Config,
        manifest: String,
        tls: Tls,
        events: mpsc::Sender<Event>,
        key_version: Arc<AtomicU32>,
        prebound: Option<std::net::TcpListener>,
        controls: Controls,
    ) -> Result<Self> {
        let Controls {
            authority,
            audit,
            key_preparation,
            readiness,
        } = controls;
        let live = authority.current()?;
        if live.manifest != manifest
            || live.config.cluster_id != config.cluster_id
            || live.config.node_id != config.node_id
            || serde_json::to_vec(&live.config.peers).ok() != serde_json::to_vec(&config.peers).ok()
        {
            return Err("peer listener configuration differs from reconciled authority");
        }
        live.require_member(config.node_id, false)?;
        let key_custody = key_preparation.clone();
        audit.configure(authority.clone(), tls.clone())?;
        key_preparation.configure(authority.clone(), tls.clone())?;
        if let Some(node) = readiness.as_ref().and_then(std::sync::Weak::upgrade) {
            node.customer
                .set(super::customer_forward::Client::new(
                    authority.clone(),
                    tls.clone(),
                ))
                .map_err(|_| "customer transport already configured")?;
            node.readiness
                .set(super::readiness::Client::new(
                    authority.clone(),
                    tls.clone(),
                ))
                .map_err(|_| "readiness transport already configured")?;
        }
        let listener = match prebound {
            Some(listener) => {
                if listener
                    .local_addr()
                    .map_err(|_| "invalid reserved Raft listener")?
                    != config.listen
                {
                    return Err("reserved Raft listener address mismatch");
                }
                listener
                    .set_nonblocking(true)
                    .map_err(|_| "invalid reserved Raft listener")?;
                tokio::net::TcpListener::from_std(listener)
                    .map_err(|_| "invalid reserved Raft listener")?
            }
            None => tokio::net::TcpListener::bind(config.listen)
                .await
                .map_err(|_| "cannot bind Raft peer listener")?,
        };
        let budget = Arc::new(Semaphore::new(MAX_FRAME));
        let handshakes = Arc::new(Semaphore::new(32));
        let hello = serde_json::to_vec(&Hello {
            channel: Channel::Raft,
            cluster: config.cluster_id.clone(),
            manifest: manifest.clone(),
            node: config.node_id,
        })
        .map_err(|_| "invalid Raft hello")?;
        let network_events = events.clone();
        let local_hello = hello.clone();
        let incoming_authority = authority.clone();
        let cluster = config.cluster_id.clone();
        let local = config.node_id;
        let incoming_budget = budget.clone();
        let observations = audit.clone();
        let incoming_tls = tls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let Ok(permit) = handshakes.clone().try_acquire_owned() else {
                    audit.record_peer(Kind::PeerOverload);
                    continue;
                };
                let acceptor = TlsAcceptor::from(incoming_tls.server.clone());
                let Ok(authority) = incoming_authority.exchange() else {
                    audit.record_peer(Kind::PeerIdentity);
                    continue;
                };
                let expected = manifest.clone();
                let cluster = cluster.clone();
                let hello = local_hello.clone();
                let events = events.clone();
                let budget = incoming_budget.clone();
                let audit = audit.clone();
                let key_preparation = key_preparation.clone();
                let readiness = readiness.clone();
                tokio::spawn(async move {
                    // Cancel the entire exchange on publication or owner closure,
                    // including idle sockets and handshakes waiting on input.
                    let mut changes = authority.clone();
                    let cancellation_audit = audit.clone();
                    tokio::select! {
                        biased;
                        _ = changes.changed() => { cancellation_audit.record_peer(Kind::PeerIdentity); }
                        _ = async move {
                    let permit = permit;
                    macro_rules! reject {
                        ($kind:ident) => {{
                            audit.record_peer(Kind::$kind);
                            return;
                        }};
                    }
                    let mut stream =
                        match tokio::time::timeout(Duration::from_secs(2), acceptor.accept(stream))
                            .await
                        {
                            Ok(Ok(stream)) => stream,
                            Ok(Err(_)) => reject!(PeerTls),
                            Err(_) => reject!(PeerTimeout),
                        };
                    let Some(hash) = fingerprint(stream.get_ref().1.peer_certificates()) else {
                        reject!(PeerIdentity);
                    };
                    let Ok(captured) = authority.current() else {
                        reject!(PeerIdentity);
                    };
                    let Some(peer) = captured.config.peers.iter().find(|p| p.accepts(&hash)) else {
                        reject!(PeerIdentity);
                    };
                    let peer_id = peer.id;
                    let raw = match tokio::time::timeout(
                        Duration::from_secs(2),
                        frame(&mut stream, 4096),
                    )
                    .await
                    {
                        Ok(Ok(raw)) => raw,
                        Ok(Err(_)) => reject!(PeerProtocol),
                        Err(_) => reject!(PeerTimeout),
                    };
                    let Ok(remote) = serde_json::from_slice::<Hello>(&raw) else {
                        reject!(PeerProtocol);
                    };
                    if remote.node != peer_id
                        || remote.node == local
                        || remote.cluster != cluster
                        || remote.manifest != expected
                    {
                        reject!(PeerIdentity);
                    }
                    let roles = if remote.channel == Channel::LearnerReadiness {
                        captured.require_member(peer_id,true).and_then(|_|captured.require_learner(local))
                    } else {
                        let voter=remote.channel!=Channel::Raft;
                        captured.require_member(peer_id,voter).and_then(|_|captured.require_member(local,voter))
                    };
                    if roles.is_err()
                        || authority.require_current(&captured).is_err()
                    {
                        reject!(PeerIdentity);
                    }
                    if remote.channel == Channel::LearnerReadiness
                        && readiness.as_ref().and_then(std::sync::Weak::upgrade)
                            .and_then(|node|node.runtime_permit.as_ref().map(|p|p.require_active().is_ok()))!=Some(true)
                    {reject!(PeerIdentity);}
                    let mut reply: Hello = serde_json::from_slice(&hello).unwrap();
                    reply.channel = remote.channel;
                    let Ok(hello) = serde_json::to_vec(&reply) else {
                        reject!(PeerTransport);
                    };
                    if !matches!(
                        tokio::time::timeout(Duration::from_secs(2), write(&mut stream, &hello))
                            .await,
                        Ok(Ok(()))
                    ) {
                        reject!(PeerTransport);
                    }
                    if remote.channel == Channel::ClusterCustody {
                        let Some(node)=readiness.as_ref().and_then(std::sync::Weak::upgrade) else {reject!(PeerIdentity);};
                        let Some(client)=node.customer.get() else {reject!(PeerIdentity);};
                        let Ok(slot)=client.custody_incoming.clone().try_acquire_owned() else {reject!(PeerOverload);};
                        let raw=match tokio::time::timeout(Duration::from_secs(2),frame(&mut stream,super::cluster_unlock::MAX_FRAME)).await {
                            Ok(Ok(raw))=>raw,Ok(Err(_))=>reject!(PeerProtocol),Err(_)=>reject!(PeerTimeout),
                        };
                        let response=match tokio::time::timeout(Duration::from_secs(6),node.answer_custody(peer_id,&raw,slot)).await {
                            Ok(Ok(response))=>response,Ok(Err(_))=>reject!(PeerProtocol),Err(_)=>reject!(PeerTimeout),
                        };
                        if authority.require_current(&captured).is_err() {reject!(PeerIdentity);}
                        if !matches!(tokio::time::timeout(Duration::from_secs(2),write(&mut stream,&response)).await,Ok(Ok(()))) {reject!(PeerTransport);}
                        return;
                    }
                    if remote.channel == Channel::Customer {
                        if stream.get_ref().0.set_nodelay(true).is_err() {reject!(PeerTransport);}
                        let Some(node)=readiness.as_ref().and_then(std::sync::Weak::upgrade) else {reject!(PeerIdentity);};
                        let Some(client)=node.customer.get() else {reject!(PeerIdentity);};
                        let Ok(_slot)=client.incoming.clone().try_acquire_owned() else {reject!(PeerOverload);};
                        let raw=match tokio::time::timeout(Duration::from_secs(2),frame(&mut stream,super::customer_forward::MAX_REQUEST)).await {
                            Ok(Ok(raw))=>zeroize::Zeroizing::new(raw),Ok(Err(_))=>reject!(PeerProtocol),Err(_)=>reject!(PeerTimeout),
                        };
                        let response=match tokio::time::timeout(Duration::from_secs(15),node.answer_customer(&raw)).await {
                            Ok(Ok(response))=>response,Ok(Err(_))=>reject!(PeerProtocol),Err(_)=>reject!(PeerTimeout),
                        };
                        if authority.require_current(&captured).is_err() {reject!(PeerIdentity);}
                        if !matches!(tokio::time::timeout(Duration::from_secs(2),write(&mut stream,&response)).await,Ok(Ok(()))) {
                            reject!(PeerTransport);
                        }
                        return;
                    }
                    if remote.channel == Channel::LearnerReadiness {
                        let Some(node)=readiness.as_ref().and_then(std::sync::Weak::upgrade) else {reject!(PeerIdentity);};
                        let Some(client)=node.readiness.get() else {reject!(PeerIdentity);};
                        let Ok(slot)=client.incoming.clone().try_acquire_owned() else {reject!(PeerOverload);};
                        let raw=match tokio::time::timeout(Duration::from_secs(2),frame(&mut stream,super::readiness::MAX_BYTES)).await {
                            Ok(Ok(raw))=>raw,Ok(Err(_))=>reject!(PeerProtocol),Err(_)=>reject!(PeerTimeout),
                        };
                        let view=captured.clone();
                        let task=tokio::task::spawn_blocking(move || {
                            let _slot=slot;
                            node.answer_readiness(peer_id,&view,&raw)
                        });
                        let response=match tokio::time::timeout(Duration::from_secs(3),task).await {
                            Ok(Ok(Ok(response)))=>response,Ok(_)=>reject!(PeerIdentity),Err(_)=>reject!(PeerTimeout),
                        };
                        if !matches!(tokio::time::timeout(Duration::from_secs(2),write(&mut stream,&response)).await,Ok(Ok(()))) {
                            reject!(PeerTransport);
                        }
                        return;
                    }
                    if remote.channel == Channel::Audit {
                        let Ok(capture) = authority.capture(peer_id) else { reject!(PeerIdentity); };
                        if !Arc::ptr_eq(&capture.view, &captured) { reject!(PeerIdentity); }
                        let Ok((challenge, secret, context)) = audit.challenge(&capture) else {
                            reject!(PeerTransport);
                        };
                        let cipher = challenge.cipher;
                        let Ok(challenge) = serde_json::to_vec(&challenge) else {
                            reject!(PeerTransport);
                        };
                        if !matches!(
                            tokio::time::timeout(
                                Duration::from_secs(2),
                                write(&mut stream, &challenge)
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            reject!(PeerTransport);
                        }
                        let raw = match tokio::time::timeout(
                            Duration::from_secs(2),
                            frame(&mut stream, super::audit_rpc::MAX_INTENT),
                        )
                        .await
                        {
                            Ok(Ok(raw)) => raw,
                            Ok(Err(_)) => reject!(PeerProtocol),
                            Err(_) => reject!(PeerTimeout),
                        };
                        let deadline = std::time::Instant::now() + Duration::from_secs(5);
                        let worker = audit.clone();
                        let work = tokio::task::spawn_blocking(move || {
                            // Retain admission while work runs, including after a
                            // disconnected client or an outer timeout.
                            let _permit = permit;
                            let plaintext =
                                super::audit_rpc::unprotect(&secret, cipher, &context, &raw)
                                    .inspect_err(|_| {
                                        worker.record_peer(Kind::PeerProtocol);
                                    })?;
                            worker.handle(peer_id, &capture, &context, &plaintext, deadline)
                        });
                        match tokio::time::timeout(Duration::from_secs(7), work).await {
                            Ok(Ok(Ok(response))) => {
                                if !matches!(
                                    tokio::time::timeout(
                                        Duration::from_secs(2),
                                        write(&mut stream, &response)
                                    )
                                    .await,
                                    Ok(Ok(()))
                                ) {
                                    reject!(PeerTransport);
                                }
                            }
                            // Invalid peer frames are counted by the worker at
                            // their rejection point; no duplicate outer count.
                            Ok(Ok(Err(_))) => {}
                            Ok(Err(_)) => reject!(PeerTransport),
                            Err(_) => reject!(PeerTimeout),
                        }
                        return;
                    }
                    if remote.channel == Channel::KeyPreparationControl {
                        let Ok(capture) = authority.capture(peer_id) else { reject!(PeerIdentity); };
                        if !Arc::ptr_eq(&capture.view, &captured) { reject!(PeerIdentity); }
                        let Ok(key_permit) = key_preparation.admit() else {
                            reject!(PeerOverload);
                        };
                        let raw = match tokio::time::timeout(
                            Duration::from_secs(2),
                            frame(&mut stream, super::key_preparation::MAX_CONTROL),
                        )
                        .await
                        {
                            Ok(Ok(raw)) => raw,
                            Ok(Err(_)) => reject!(PeerProtocol),
                            Err(_) => reject!(PeerTimeout),
                        };
                        let work = tokio::task::spawn_blocking(move || {
                            let _permits = (permit, key_permit);
                            key_preparation.control_captured(&capture, &raw)
                        });
                        match tokio::time::timeout(Duration::from_secs(7), work).await {
                            Ok(Ok(Ok(response))) => {
                                if !matches!(
                                    tokio::time::timeout(
                                        Duration::from_secs(2),
                                        write(&mut stream, &response)
                                    )
                                    .await,
                                    Ok(Ok(()))
                                ) {
                                    reject!(PeerTransport);
                                }
                            }
                            Ok(Ok(Err(_))) => {}
                            Ok(Err(_)) => reject!(PeerTransport),
                            Err(_) => reject!(PeerTimeout),
                        }
                        return;
                    }
                    if remote.channel == Channel::KeyPreparation {
                        let Ok(capture) = authority.capture(peer_id) else { reject!(PeerIdentity); };
                        if !Arc::ptr_eq(&capture.view, &captured) { reject!(PeerIdentity); }
                        let Ok(key_permit) = key_preparation.admit() else {
                            reject!(PeerOverload);
                        };
                        let begin = match tokio::time::timeout(
                            Duration::from_secs(2),
                            frame(&mut stream, super::key_preparation::MAX_CONTROL),
                        )
                        .await
                        {
                            Ok(Ok(raw)) => raw,
                            Ok(Err(_)) => reject!(PeerProtocol),
                            Err(_) => reject!(PeerTimeout),
                        };
                        let endpoint = key_preparation.clone();
                        // Retain both capacities through all blocking work,
                        // even if the socket closes or an outer timeout expires.
                        let preparation = tokio::task::spawn_blocking(move || {
                            let result = endpoint.challenge_captured(&capture, &begin);
                            (result, permit, key_permit)
                        });
                        let (challenge, exchange, permit, key_permit) =
                            match tokio::time::timeout(Duration::from_secs(7), preparation).await {
                                Ok(Ok((Ok((challenge, exchange)), permit, key_permit))) => {
                                    (challenge, exchange, permit, key_permit)
                                }
                                Ok(Ok((Err(_), _, _))) => reject!(PeerIdentity),
                                Ok(Err(_)) => reject!(PeerTransport),
                                Err(_) => reject!(PeerTimeout),
                            };
                        if !matches!(
                            tokio::time::timeout(
                                Duration::from_secs(2),
                                write(&mut stream, &challenge)
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            reject!(PeerTransport);
                        }
                        let raw = match tokio::time::timeout(
                            Duration::from_secs(2),
                            frame(&mut stream, super::key_preparation::MAX_CONTROL),
                        )
                        .await
                        {
                            Ok(Ok(raw)) => raw,
                            Ok(Err(_)) => reject!(PeerProtocol),
                            Err(_) => reject!(PeerTimeout),
                        };
                        let work = tokio::task::spawn_blocking(move || {
                            let (_permit, _key_permit) = (permit, key_permit);
                            key_preparation.finish(exchange, &raw)
                        });
                        match tokio::time::timeout(Duration::from_secs(7), work).await {
                            Ok(Ok(Ok(response))) => {
                                if !matches!(
                                    tokio::time::timeout(
                                        Duration::from_secs(2),
                                        write(&mut stream, &response)
                                    )
                                    .await,
                                    Ok(Ok(()))
                                ) {
                                    reject!(PeerTransport);
                                }
                            }
                            Ok(Ok(Err(_))) => reject!(PeerProtocol),
                            Ok(Err(_)) => reject!(PeerTransport),
                            Err(_) => reject!(PeerTimeout),
                        }
                        return;
                    }
                    let _permit = permit;
                    loop {
                        // Cap allocations globally before reading a peer-controlled body.
                        let size =
                            match tokio::time::timeout(Duration::from_secs(10), stream.read_u32())
                                .await
                            {
                                Ok(Ok(size)) => size,
                                Ok(Err(_)) => reject!(PeerTransport),
                                Err(_) => reject!(PeerTimeout),
                            };
                        if size < 4 || size as usize > MAX_FRAME {
                            reject!(PeerProtocol);
                        }
                        let Ok(memory) = budget.clone().try_acquire_many_owned(size) else {
                            reject!(PeerOverload);
                        };
                        let mut bytes = vec![0; size as usize];
                        if !matches!(
                            tokio::time::timeout(
                                Duration::from_secs(4),
                                stream.read_exact(&mut bytes)
                            )
                            .await,
                            Ok(Ok(_))
                        ) {
                            reject!(PeerTransport);
                        }
                        let version = u32::from_be_bytes(bytes[..4].try_into().unwrap());
                        let Ok(message) = Message::decode(&bytes[4..]) else {
                            reject!(PeerProtocol);
                        };
                        if message.from != peer_id || message.to != local
                            || authority.require_current(&captured).is_err()
                            || captured.require_member(peer_id, message.get_msg_type() == raft::eraftpb::MessageType::MsgPropose).is_err()
                        {
                            reject!(PeerIdentity);
                        }
                        if events
                            .try_send(Event::Message(Box::new(message), version, memory, captured.clone()))
                            .is_err()
                        {
                            reject!(PeerOverload);
                        }
                    }
                        } => {}
                    }
                });
            }
        });
        let senders = senders::Pool::start(
            authority.clone(),
            tls,
            network_events.clone(),
            observations.clone(),
        )?;
        Ok(Self {
            authority,
            key_custody,
            senders,
            budget,
            events: network_events,
            key_version,
            observations,
        })
    }
    pub(super) fn admit_message(
        &self,
        captured: &Arc<super::peer_authority::View>,
        message: &Message,
    ) -> Result<()> {
        self.authority.require_current(captured)?;
        if message.to != captured.config.node_id {
            return Err("peer message target differs from live local identity");
        }
        captured.require_member(captured.config.node_id, false)?;
        captured.require_member(message.from, sender_requires_voter(message.get_msg_type()))
    }
    pub(super) fn record_peer(&self, kind: Kind) {
        self.observations.record_peer(kind);
    }
    pub(super) fn effective_key_version(&self) -> u32 {
        let version = self.key_version.load(Ordering::Acquire);
        if self.key_custody.is_open() {
            version
        } else {
            0
        }
    }
    pub fn send(&self, message: Message) {
        let snapshot = message.get_msg_type() == raft::eraftpb::MessageType::MsgSnapshot;
        let failed = || {
            self.observations.record_peer(Kind::PeerOverload);
            let _ = self.events.try_send(Event::TransportStatus {
                to: message.to,
                snapshot,
                success: false,
            });
        };
        let Ok(authority) = self.authority.current() else {
            failed();
            return;
        };
        if authority
            .require_member(
                authority.config.node_id,
                sender_requires_voter(message.get_msg_type()),
            )
            .is_err()
            || authority.require_member(message.to, false).is_err()
        {
            failed();
            return;
        }
        let Ok(sender) = self.senders.sender(&authority, message.to) else {
            failed();
            return;
        };
        let size = u32::try_from(message.encoded_len())
            .unwrap_or(u32::MAX)
            .saturating_add(4);
        if size == 0 || size as usize > MAX_FRAME {
            failed();
            return;
        }
        let Ok(permit) = self.budget.clone().try_acquire_many_owned(size) else {
            failed();
            return;
        };
        let message_bytes = message.encode_to_vec();
        let mut bytes = Vec::with_capacity(message_bytes.len() + 4);
        bytes.extend_from_slice(&self.effective_key_version().to_be_bytes());
        bytes.extend_from_slice(&message_bytes);
        if sender
            .try_send(Packet {
                authority,
                bytes,
                snapshot,
                _permit: permit,
                destination: message.to,
                events: self.events.clone(),
                finished: false,
            })
            .is_err()
        {
            self.observations.record_peer(Kind::PeerOverload);
        }
    }
}

/// Learners acknowledge replication; they do not originate leadership, votes,
/// snapshots, reads or proposals. Keep the same rule on both transport sides.
fn sender_requires_voter(kind: raft::eraftpb::MessageType) -> bool {
    !matches!(
        kind,
        raft::eraftpb::MessageType::MsgAppendResponse
            | raft::eraftpb::MessageType::MsgHeartbeatResponse
    )
}

/// One connection, one fresh server challenge, one audit intent. No resend on
/// disconnection or timeout: the remote commit outcome may be unknown.
pub(super) async fn audit_call(
    tls: &Tls,
    identity: &crate::integrity::Identity,
    event: &serde_json::Value,
    observations: &crate::denial_audit::Collector,
    capture: &super::peer_authority::Capture,
) -> Result<()> {
    capture.revalidate()?;
    let config = &capture.view.config;
    let manifest = capture.view.manifest.as_str();
    let peer = config
        .peers
        .iter()
        .find(|p| p.id == capture.peer)
        .ok_or("peer audit target unavailable")?;
    let denied = |kind, reason| {
        observations.record(Plane::Peer, kind);
        reason
    };
    let tcp = tokio::net::TcpStream::connect(&peer.address)
        .await
        .map_err(|_| denied(Kind::PeerTransport, "peer audit connect failed"))?;
    tcp.set_nodelay(true)
        .map_err(|_| denied(Kind::PeerTransport, "peer audit socket unavailable"))?;
    let name = ServerName::try_from(peer.server_name.clone())
        .map_err(|_| denied(Kind::PeerIdentity, "invalid peer audit server"))?;
    let mut stream = TlsConnector::from(tls.client.clone())
        .connect(name, tcp)
        .await
        .map_err(|_| denied(Kind::PeerTls, "peer audit TLS failed"))?;
    if fingerprint(stream.get_ref().1.peer_certificates()).is_none_or(|hash| !peer.accepts(&hash)) {
        return Err(denied(
            Kind::PeerIdentity,
            "peer audit certificate mismatch",
        ));
    }
    let hello = Hello {
        channel: Channel::Audit,
        cluster: config.cluster_id.clone(),
        manifest: manifest.into(),
        node: config.node_id,
    };
    let encoded = serde_json::to_vec(&hello)
        .map_err(|_| denied(Kind::PeerProtocol, "invalid peer audit hello"))?;
    write(&mut stream, &encoded)
        .await
        .map_err(|_| denied(Kind::PeerTransport, "peer audit handshake failed"))?;
    let raw = frame(&mut stream, 4096)
        .await
        .map_err(|_| denied(Kind::PeerTransport, "peer audit handshake failed"))?;
    let reply: Hello = serde_json::from_slice(&raw)
        .map_err(|_| denied(Kind::PeerProtocol, "invalid peer audit hello"))?;
    if reply.channel != Channel::Audit
        || reply.cluster != config.cluster_id
        || reply.manifest != manifest
        || reply.node != peer.id
    {
        return Err(denied(Kind::PeerIdentity, "peer audit membership mismatch"));
    }
    let raw = frame(&mut stream, 32768)
        .await
        .map_err(|_| denied(Kind::PeerTransport, "peer audit challenge unavailable"))?;
    let challenge: super::audit_rpc::Challenge = serde_json::from_slice(&raw)
        .map_err(|_| denied(Kind::PeerProtocol, "invalid peer audit challenge"))?;
    let base = super::audit_rpc::context(
        &config.cluster_id,
        manifest,
        config.node_id,
        peer.id,
        &challenge.nonce,
    )?;
    let base = capture.bind(&base)?;
    let context = challenge
        .verify_with_trust(&capture.view.trust, peer.id, &base)
        .map_err(|error| denied(Kind::PeerIdentity, error))?;
    let request = zeroize::Zeroizing::new(super::audit_rpc::request_with_trust(
        identity,
        &capture.view.trust,
        &context,
        event,
    )?);
    let protected =
        super::audit_rpc::protect(&challenge.public_key, challenge.cipher, &context, &request)?;
    if protected.len() > super::audit_rpc::MAX_INTENT {
        return Err("peer audit request too large");
    }
    capture.revalidate()?;
    write(&mut stream, &protected)
        .await
        .map_err(|_| denied(Kind::PeerTransport, "peer audit outcome unknown"))?;
    let response = frame(&mut stream, super::audit_rpc::MAX_INTENT)
        .await
        .map_err(|_| denied(Kind::PeerTransport, "peer audit outcome unknown"))?;
    capture.revalidate()?;
    super::audit_rpc::verify_response_with_trust(
        &capture.view.trust,
        peer.id,
        &context,
        &request,
        &response,
    )
    .inspect_err(|&error| {
        if error != "peer audit commit unconfirmed" {
            observations.record(Plane::Peer, Kind::PeerIdentity);
        }
    })
}

async fn key_peer_stream(
    config: &Config,
    manifest: &str,
    tls: &Tls,
    peer: &super::Peer,
    channel: Channel,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let tcp = tokio::net::TcpStream::connect(&peer.address)
        .await
        .map_err(|_| "preparation connect failed")?;
    let name =
        ServerName::try_from(peer.server_name.clone()).map_err(|_| "invalid preparation server")?;
    let mut stream = TlsConnector::from(tls.client.clone())
        .connect(name, tcp)
        .await
        .map_err(|_| "preparation TLS failed")?;
    if fingerprint(stream.get_ref().1.peer_certificates()).is_none_or(|hash| !peer.accepts(&hash)) {
        return Err("preparation certificate mismatch");
    }
    let hello = Hello {
        channel,
        cluster: config.cluster_id.clone(),
        manifest: manifest.into(),
        node: config.node_id,
    };
    write(
        &mut stream,
        &serde_json::to_vec(&hello).map_err(|_| "invalid preparation hello")?,
    )
    .await
    .map_err(|_| "preparation handshake failed")?;
    let reply: Hello = serde_json::from_slice(
        &frame(&mut stream, 4096)
            .await
            .map_err(|_| "preparation handshake failed")?,
    )
    .map_err(|_| "invalid preparation hello")?;
    if reply.channel != channel
        || reply.cluster != config.cluster_id
        || reply.manifest != manifest
        || reply.node != peer.id
    {
        return Err("preparation membership mismatch");
    }
    Ok(stream)
}

pub(super) async fn custody_call(
    tls: &Tls,
    capture: &super::peer_authority::Capture,
    request: &[u8],
) -> Result<Vec<u8>> {
    capture
        .run(async {
            let view = &capture.view;
            let peer = view
                .config
                .peers
                .iter()
                .find(|p| p.id == capture.peer)
                .ok_or("custody peer unavailable")?;
            let mut stream = key_peer_stream(
                &view.config,
                &view.manifest,
                tls,
                peer,
                Channel::ClusterCustody,
            )
            .await?;
            write(&mut stream, request)
                .await
                .map_err(|_| "custody request transport failed")?;
            frame(&mut stream, super::cluster_unlock::MAX_FRAME)
                .await
                .map_err(|_| "custody response transport failed")
        })
        .await
}

pub(super) async fn customer_call(
    tls: &Tls,
    capture: &super::peer_authority::Capture,
    request: &[u8],
) -> Result<Vec<u8>> {
    capture.revalidate()?;
    capture
        .run(async {
            let view = &capture.view;
            let peer = view
                .config
                .peers
                .iter()
                .find(|peer| peer.id == capture.peer)
                .ok_or("customer peer unavailable")?;
            let mut stream =
                key_peer_stream(&view.config, &view.manifest, tls, peer, Channel::Customer).await?;
            stream
                .get_ref()
                .0
                .set_nodelay(true)
                .map_err(|_| "customer socket unavailable")?;
            write(&mut stream, request)
                .await
                .map_err(|_| "customer request transport failed")?;
            frame(&mut stream, super::customer_forward::MAX_RESPONSE)
                .await
                .map_err(|_| "customer response transport failed")
        })
        .await
}

pub(super) async fn readiness_call(
    tls: &Tls,
    view: &super::peer_authority::View,
    target: u64,
    request: &[u8],
) -> Result<Vec<u8>> {
    view.require_member(view.config.node_id, true)?;
    view.require_learner(target)?;
    let peer = view
        .config
        .peers
        .iter()
        .find(|p| p.id == target)
        .ok_or("readiness peer unavailable")?;
    let mut stream = key_peer_stream(
        &view.config,
        &view.manifest,
        tls,
        peer,
        Channel::LearnerReadiness,
    )
    .await?;
    write(&mut stream, request)
        .await
        .map_err(|_| "readiness request failed")?;
    frame(&mut stream, super::readiness::MAX_BYTES)
        .await
        .map_err(|_| "readiness response failed")
}

pub(super) async fn key_control_call(
    tls: &Tls,
    identity: &crate::integrity::Identity,
    intent: &crate::key_lifecycle::Intent,
    action: crate::key_lifecycle::PreparationAction,
    capture: &super::peer_authority::Capture,
) -> Result<crate::key_lifecycle::PreparationObservation> {
    capture.require_control_intent(intent)?;
    if !intent.target_nodes.contains(&capture.peer) {
        return Err("storage control target not in intent");
    }
    capture
        .run(async {
            let config = &capture.view.config;
            let peer = config
                .peers
                .iter()
                .find(|peer| peer.id == capture.peer)
                .ok_or("storage control target unavailable")?;
            let mut stream = key_peer_stream(
                config,
                &capture.view.manifest,
                tls,
                peer,
                Channel::KeyPreparationControl,
            )
            .await?;
            let request =
                super::key_preparation::control::request(identity, capture, intent, action)?;
            capture.revalidate()?;
            write(&mut stream, &request)
                .await
                .map_err(|_| "storage control outcome unknown")?;
            let response = frame(&mut stream, super::key_preparation::MAX_CONTROL)
                .await
                .map_err(|_| "storage control outcome unknown")?;
            super::key_preparation::control::verify_response(capture, peer.id, &request, &response)
        })
        .await
}

pub(super) async fn key_preparation_call(
    tls: &Tls,
    identity: &crate::integrity::Identity,
    intent: &crate::key_lifecycle::Intent,
    payload: &[u8],
    capture: &super::peer_authority::Capture,
) -> Result<super::key_preparation::Observation> {
    capture.require_intent(intent)?;
    capture
        .run(async {
            let config = &capture.view.config;
            let peer = config
                .peers
                .iter()
                .find(|peer| peer.id == capture.peer)
                .ok_or("storage preparation target unavailable")?;
            let mut stream = key_peer_stream(
                config,
                &capture.view.manifest,
                tls,
                peer,
                Channel::KeyPreparation,
            )
            .await?;
            let begin = super::key_preparation::begin(identity, capture, intent)?;
            capture.revalidate()?;
            write(&mut stream, &begin)
                .await
                .map_err(|_| "preparation request failed")?;
            let challenge = frame(&mut stream, super::key_preparation::MAX_CONTROL)
                .await
                .map_err(|_| "preparation challenge unavailable")?;
            let (request, context) = super::key_preparation::request(
                identity, capture, intent, &begin, &challenge, payload,
            )?;
            capture.revalidate()?;
            write(&mut stream, &request)
                .await
                .map_err(|_| "preparation outcome unknown")?;
            let response = frame(&mut stream, super::key_preparation::MAX_CONTROL)
                .await
                .map_err(|_| "preparation outcome unknown")?;
            super::key_preparation::verify_response(
                capture, peer.id, intent, &context, &request, &response,
            )
        })
        .await
}

#[cfg(test)]
pub(super) enum RejectionProbe {
    Hello,
    Frame,
    Proposal,
    AuditChannel,
    PreparationChannel,
    ControlChannel,
}
#[cfg(test)]
pub(super) fn invalid_peer_probe(
    config: &Config,
    target: u64,
    manifest: &str,
    probe: RejectionProbe,
) {
    let peer = config.peers.iter().find(|p| p.id == target).unwrap();
    let tls = Tls::load(config).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let probe = async {
            let tcp = tokio::net::TcpStream::connect(&peer.address).await.unwrap();
            let name = ServerName::try_from(peer.server_name.clone()).unwrap();
            let mut stream = TlsConnector::from(tls.client)
                .connect(name, tcp)
                .await
                .unwrap();
            let hello = Hello {
                channel: match probe {
                    RejectionProbe::AuditChannel => Channel::Audit,
                    RejectionProbe::PreparationChannel => Channel::KeyPreparation,
                    RejectionProbe::ControlChannel => Channel::KeyPreparationControl,
                    _ => Channel::Raft,
                },
                cluster: config.cluster_id.clone(),
                manifest: manifest.into(),
                node: config.node_id,
            };
            write(&mut stream, &serde_json::to_vec(&hello).unwrap())
                .await
                .unwrap();
            match probe {
                RejectionProbe::Hello
                | RejectionProbe::AuditChannel
                | RejectionProbe::PreparationChannel
                | RejectionProbe::ControlChannel => {}
                RejectionProbe::Frame => {
                    frame(&mut stream, 4096).await.unwrap();
                    write(&mut stream, &[0]).await.unwrap();
                }
                RejectionProbe::Proposal => {
                    frame(&mut stream, 4096).await.unwrap();
                    let mut message = Message {
                        from: config.node_id,
                        to: target,
                        ..Default::default()
                    };
                    message.set_msg_type(raft::eraftpb::MessageType::MsgPropose);
                    message.entries.push(raft::eraftpb::Entry {
                        data: b"{}".to_vec(),
                        ..Default::default()
                    });
                    let mut raw = 0u32.to_be_bytes().to_vec();
                    raw.extend_from_slice(&message.encode_to_vec());
                    write(&mut stream, &raw).await.unwrap();
                    return;
                }
            }
            assert!(
                frame(&mut stream, 4096).await.is_err(),
                "rejected peer was acknowledged"
            );
        };
        tokio::time::timeout(Duration::from_secs(5), probe)
            .await
            .unwrap();
    });
}

#[cfg(test)]
mod learner_role_tests {
    use super::*;
    use raft::eraftpb::MessageType::*;

    #[test]
    fn live_learner_transport_allows_replication_responses_and_requires_voters_for_authority() {
        for response in [MsgAppendResponse, MsgHeartbeatResponse] {
            assert!(!sender_requires_voter(response));
        }
        for message in [
            MsgAppend,
            MsgHeartbeat,
            MsgSnapshot,
            MsgRequestVote,
            MsgRequestVoteResponse,
            MsgRequestPreVote,
            MsgRequestPreVoteResponse,
            MsgTimeoutNow,
            MsgPropose,
            MsgReadIndex,
            MsgReadIndexResp,
            MsgTransferLeader,
        ] {
            assert!(sender_requires_voter(message));
        }
    }
}
