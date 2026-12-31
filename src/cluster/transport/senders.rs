//! Bounded sender queues follow the owner's exact published authority instance.
use super::{fingerprint, frame, write, Channel, Hello, Packet, Tls};
use crate::cluster::{
    audit_rpc::Endpoint,
    peer_authority::{Handle, View},
    Event, Peer, Result,
};
use crate::denial_audit::Kind;
use std::{
    collections::BTreeMap,
    net::{SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::Duration,
};
use tokio::{net::TcpStream, sync::mpsc, sync::Semaphore, task::JoinHandle};
use tokio_rustls::{rustls::pki_types::ServerName, TlsConnector};

const QUEUE: usize = 8;
const MEMBERS: usize = 16;

struct Entry {
    sender: mpsc::Sender<Packet>,
    task: JoinHandle<()>,
}
impl Drop for Entry {
    fn drop(&mut self) {
        self.task.abort();
    }
}
#[derive(Default)]
struct State {
    view: Option<Arc<View>>,
    entries: BTreeMap<u64, Entry>,
}
impl State {
    fn clear(&mut self) {
        self.entries.clear();
        self.view = None;
    }
}
struct Scope {
    node: u64,
    cluster: String,
    manifest: String,
    root: Option<String>,
}
pub(super) struct Pool {
    state: Mutex<State>,
    scope: Scope,
    authority: Handle,
    tls: Tls,
    observations: Arc<Endpoint>,
    lookups: Arc<Semaphore>,
    supervisor: OnceLock<JoinHandle<()>>,
}
impl Drop for Pool {
    fn drop(&mut self) {
        if let Some(task) = self.supervisor.get() {
            task.abort();
        }
        self.state
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }
}
impl Pool {
    pub fn start(
        authority: Handle,
        tls: Tls,
        _events: mpsc::Sender<Event>,
        observations: Arc<Endpoint>,
    ) -> Result<Arc<Self>> {
        let view = authority.current()?;
        let pool = Arc::new(Self {
            scope: Scope {
                node: view.config.node_id,
                cluster: view.config.cluster_id.clone(),
                manifest: view.manifest.clone(),
                root: view
                    .config
                    .authority
                    .as_ref()
                    .map(|pin| pin.root_sha384.clone()),
            },
            state: Mutex::new(State::default()),
            authority: authority.clone(),
            tls,
            observations,
            lookups: Arc::new(Semaphore::new(MEMBERS)),
            supervisor: OnceLock::new(),
        });
        let mut changes = authority.exchange()?;
        pool.reconcile(&authority.current()?)?;
        let weak = Arc::downgrade(&pool);
        let task = tokio::spawn(async move {
            loop {
                changes.changed().await;
                let Some(pool) = weak.upgrade() else {
                    break;
                };
                match pool.authority.current() {
                    Ok(view) => {
                        let _ = pool.reconcile(&view);
                    }
                    Err(_) => pool.suspend(),
                }
                if pool.authority.is_closed() {
                    break;
                }
            }
        });
        pool.supervisor.set(task).map_err(|task| {
            task.abort();
            "peer sender supervisor already configured"
        })?;
        Ok(pool)
    }
    fn locked(&self) -> Result<MutexGuard<'_, State>> {
        self.state.lock().map_err(|poison| {
            poison.into_inner().clear();
            "peer sender state poisoned"
        })
    }
    fn suspend(&self) {
        if let Ok(mut state) = self.locked() {
            state.clear();
        }
    }
    fn valid(&self, view: &Arc<View>) -> Result<()> {
        self.authority.require_current(view)?;
        if view.config.node_id != self.scope.node
            || view.config.cluster_id != self.scope.cluster
            || view.manifest != self.scope.manifest
            || view
                .config
                .authority
                .as_ref()
                .map(|pin| pin.root_sha384.as_str())
                != self.scope.root.as_deref()
            || view.config.peers.len() > MEMBERS
            || !view
                .config
                .peers
                .iter()
                .any(|peer| peer.id == self.scope.node && peer.accepts(&self.tls.local_sha384))
        {
            return Err("peer sender immutable identity mismatch");
        }
        view.require_member(self.scope.node, false)
    }
    fn reconcile(&self, view: &Arc<View>) -> Result<()> {
        let mut state = self.locked()?;
        if let Err(error) = self.valid(view) {
            state.clear();
            return Err(error);
        }
        if !state
            .view
            .as_ref()
            .is_some_and(|old| Arc::ptr_eq(old, view))
        {
            // Aborting futures closes stale sockets and drops every queued/in-
            // flight Packet. Their drop guards report failure and return budget.
            state.clear();
            state.view = Some(view.clone());
        }
        for peer in &view.config.peers {
            if peer.id == self.scope.node || view.require_member(peer.id, false).is_err() {
                continue;
            }
            if state
                .entries
                .get(&peer.id)
                .is_some_and(|entry| !entry.task.is_finished())
            {
                continue;
            }
            let (sender, incoming) = mpsc::channel(QUEUE);
            let worker = Worker {
                peer: peer.clone(),
                view: view.clone(),
                authority: self.authority.clone(),
                tls: self.tls.clone(),
                observations: self.observations.clone(),
                lookups: self.lookups.clone(),
            };
            let task = tokio::spawn(worker.run(incoming));
            state.entries.insert(peer.id, Entry { sender, task });
        }
        Ok(())
    }
    pub fn sender(&self, view: &Arc<View>, destination: u64) -> Result<mpsc::Sender<Packet>> {
        // Publication cannot wait for network work. Reconciliation creates only
        // bounded channels/tasks; Tokio never polls a spawned future inline.
        // Doing it here also covers sends before the supervisor has been polled.
        self.reconcile(view)?;
        let state = self.locked()?;
        self.valid(view)?;
        if !state
            .view
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, view))
        {
            return Err("peer sender generation changed");
        }
        state
            .entries
            .get(&destination)
            .map(|entry| entry.sender.clone())
            .ok_or("peer sender unavailable")
    }
}

struct Worker {
    peer: Peer,
    view: Arc<View>,
    authority: Handle,
    tls: Tls,
    observations: Arc<Endpoint>,
    lookups: Arc<Semaphore>,
}
impl Worker {
    async fn run(self, mut incoming: mpsc::Receiver<Packet>) {
        let Ok(mut changes) = self.authority.exchange() else {
            return;
        };
        if self.authority.require_current(&self.view).is_err() {
            return;
        }
        let work = async {
            let hello = match serde_json::to_vec(&Hello {
                channel: Channel::Raft,
                cluster: self.view.config.cluster_id.clone(),
                manifest: self.view.manifest.clone(),
                node: self.view.config.node_id,
            }) {
                Ok(hello) => hello,
                Err(_) => return,
            };
            let connector = TlsConnector::from(self.tls.client.clone());
            let mut connection = None;
            let mut outage_reported = false;
            while let Some(mut packet) = incoming.recv().await {
                if !Arc::ptr_eq(&packet.authority, &self.view)
                    || self.authority.require_current(&self.view).is_err()
                {
                    continue;
                }
                if connection.is_none() {
                    let connect = async {
                        let tcp = connect(&self.peer.address, self.lookups.clone()).await?;
                        tcp.set_nodelay(true)?;
                        let name = ServerName::try_from(self.peer.server_name.clone())
                            .map_err(|_| std::io::ErrorKind::InvalidInput)?;
                        let mut stream = connector.connect(name, tcp).await?;
                        if fingerprint(stream.get_ref().1.peer_certificates())
                            .is_none_or(|hash| !self.peer.accepts(&hash))
                        {
                            return Err(std::io::ErrorKind::PermissionDenied.into());
                        }
                        write(&mut stream, &hello).await?;
                        let remote: Hello =
                            serde_json::from_slice(&frame(&mut stream, 4096).await?)
                                .map_err(|_| std::io::ErrorKind::InvalidData)?;
                        if remote.channel != Channel::Raft
                            || remote.node != self.peer.id
                            || remote.cluster != self.view.config.cluster_id
                            || remote.manifest != self.view.manifest
                        {
                            return Err(std::io::ErrorKind::PermissionDenied.into());
                        }
                        Ok::<_, std::io::Error>(stream)
                    };
                    match tokio::time::timeout(Duration::from_secs(2), connect).await {
                        Ok(Ok(stream)) => connection = Some(stream),
                        _ => {
                            if !outage_reported {
                                self.observations.record_peer(Kind::PeerTransport);
                                outage_reported = true;
                            }
                            continue;
                        }
                    }
                }
                let delivered = self.authority.require_current(&self.view).is_ok()
                    && matches!(
                        tokio::time::timeout(
                            Duration::from_secs(4),
                            write(connection.as_mut().unwrap(), &packet.bytes)
                        )
                        .await,
                        Ok(Ok(()))
                    )
                    && self.authority.require_current(&self.view).is_ok();
                if !delivered {
                    if !outage_reported {
                        self.observations.record_peer(Kind::PeerTransport);
                        outage_reported = true;
                    }
                    connection = None;
                } else {
                    outage_reported = false;
                }
                packet.finish(delivered);
            }
        };
        tokio::select! { biased; _=changes.changed()=>{}, _=work=>{} }
    }
}

async fn connect(address: &str, budget: Arc<Semaphore>) -> std::io::Result<TcpStream> {
    if let Ok(address) = address.parse::<SocketAddr>() {
        return TcpStream::connect(address).await;
    }
    // The blocking lookup retains its permit even if its waiting sender is
    // cancelled or times out. Authority churn cannot queue unbounded DNS work.
    let permit = budget
        .try_acquire_owned()
        .map_err(|_| std::io::ErrorKind::WouldBlock)?;
    let address = address.to_string();
    let addresses = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        address
            .to_socket_addrs()
            .map(|addresses| addresses.take(MEMBERS).collect::<Vec<_>>())
    })
    .await
    .map_err(|_| std::io::ErrorKind::Other)??;
    let mut error = std::io::Error::from(std::io::ErrorKind::AddrNotAvailable);
    for address in addresses {
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(failed) => error = failed,
        }
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::{peer_authority, Status};
    use std::{os::unix::fs::PermissionsExt, path::Path};
    use tokio_rustls::TlsAcceptor;

    // Synthetic owner publication exercises transport only, not membership admission.
    #[tokio::test]
    async fn publication_adds_tls_sender_and_retires_previous_queues() {
        let identities = crate::integrity::Identity::test_cluster("sender-publication", &[1, 2, 3]);
        let (owner, authority) = peer_authority::test_handle(&identities[0]);
        let original = authority.current().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = original.config.clone();
        config.ca_file = fixtures.join("raft-test-ca.pem");
        for peer in &mut config.peers {
            let cert =
                std::fs::read(fixtures.join(format!("raft-test-node-{}.pem", peer.id))).unwrap();
            let cert = rustls_pemfile::certs(&mut std::io::BufReader::new(cert.as_slice()))
                .next()
                .unwrap()
                .unwrap();
            peer.certificate_sha384 = crate::identity::fingerprint(cert.as_ref());
            peer.server_name = "localhost".into();
            if peer.id == 3 {
                peer.address = listener.local_addr().unwrap().to_string();
            }
        }
        let mut load = |node: u64| {
            let key = dir.path().join(format!("node-{node}.key"));
            std::fs::copy(fixtures.join(format!("raft-test-node-{node}.key")), &key).unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            config.node_id = node;
            config.certificate_file = fixtures.join(format!("raft-test-node-{node}.pem"));
            config.private_key_file = key;
            Tls::load(&config).unwrap()
        };
        let tls = load(1);
        let remote_tls = load(3);
        config.node_id = 1;
        let make_view = |config| {
            Arc::new(View {
                config,
                manifest: original.manifest.clone(),
                trust: original.trust.clone(),
                configuration: original.configuration.clone(),
                binding: original.binding.clone(),
                shared_binding: original.shared_binding.clone(),
            })
        };
        let full = make_view(config.clone());
        config.peers.retain(|peer| peer.id != 3);
        let initial = make_view(config);
        owner.send_replace(Some(initial.clone()));
        let (events, mut reports) = mpsc::channel(16);
        let observations = Arc::new(Endpoint::new(
            identities[0].clone(),
            Arc::new(Mutex::new(Status::default())),
            Arc::new(Default::default()),
        ));
        let pool = Pool::start(authority.clone(), tls, events.clone(), observations).unwrap();
        assert!(pool.sender(&initial, 3).is_err());
        let old = pool.sender(&initial, 2).unwrap();
        owner.send_replace(Some(full.clone()));
        let sender = pool.sender(&full, 3).unwrap();
        tokio::time::timeout(Duration::from_secs(2), old.closed())
            .await
            .unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = TlsAcceptor::from(remote_tls.server)
                .accept(tcp)
                .await
                .unwrap();
            let hello: Hello =
                serde_json::from_slice(&frame(&mut stream, 4096).await.unwrap()).unwrap();
            assert_eq!(hello.node, 1);
            let response = serde_json::to_vec(&Hello { node: 3, ..hello }).unwrap();
            write(&mut stream, &response).await.unwrap();
            assert_eq!(frame(&mut stream, 4096).await.unwrap(), b"test-frame");
        });
        let budget = Arc::new(Semaphore::new(32));
        sender
            .try_send(Packet {
                snapshot: true,
                authority: full.clone(),
                bytes: b"test-frame".to_vec(),
                _permit: budget.clone().try_acquire_many_owned(16).unwrap(),
                destination: 3,
                events: events.clone(),
                finished: false,
            })
            .unwrap_or_else(|_| panic!("sender queue unavailable"));
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(5), reports.recv())
                .await
                .unwrap(),
            Some(Event::TransportStatus {
                to: 3,
                snapshot: true,
                success: true
            })
        ));
        assert!(reports.try_recv().is_err());
        assert_eq!(budget.available_permits(), 32);
        // Current-thread execution leaves this packet queued until suspension.
        sender
            .try_send(Packet {
                snapshot: true,
                authority: full.clone(),
                bytes: vec![0; 16],
                _permit: budget.clone().try_acquire_many_owned(16).unwrap(),
                destination: 3,
                events,
                finished: false,
            })
            .unwrap_or_else(|_| panic!("sender queue unavailable"));
        owner.send_replace(None);
        pool.suspend();
        tokio::time::timeout(Duration::from_secs(2), sender.closed())
            .await
            .unwrap();
        assert!(pool.locked().unwrap().entries.is_empty());
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), reports.recv())
                .await
                .unwrap(),
            Some(Event::TransportStatus {
                to: 3,
                snapshot: true,
                success: false
            })
        ));
        assert!(reports.try_recv().is_err());
        assert_eq!(budget.available_permits(), 32);
        owner.send_replace(Some(full.clone()));
        let resumed = pool.sender(&full, 3).unwrap();
        drop(owner);
        tokio::time::timeout(Duration::from_secs(2), resumed.closed())
            .await
            .unwrap();
        assert!(pool.locked().unwrap().entries.is_empty());
    }
}
