//! Worker-held application ownership, retained through runtime teardown rather
//! than through the lifetime of a public Node status handle.
use super::*;

#[derive(Default)]
struct State {
    closed: bool,
    lease: Option<crate::admission::ApplicationLease>,
}
#[derive(Default)]
pub(super) struct Slot {
    state: Mutex<State>,
    #[cfg(test)]
    exit_gate: Mutex<Option<(mpsc::SyncSender<()>, mpsc::Receiver<()>)>>,
}
pub(super) struct Guard {
    slot: Arc<Slot>,
    status: Arc<Mutex<Status>>,
}
impl Slot {
    pub(super) fn from_lease(lease: crate::admission::ApplicationLease) -> Self {
        Self {
            state: Mutex::new(State {
                closed: false,
                lease: Some(lease),
            }),
            #[cfg(test)]
            exit_gate: Mutex::new(None),
        }
    }
    pub(super) fn retain(
        &self,
        root: &crate::admission::ApplicationRoot,
        anchor: &std::fs::File,
    ) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "application lease unavailable")?;
        if state.closed {
            return Err("application lease owner closed");
        }
        if let Some(lease) = &state.lease {
            return lease.require_root(root);
        }
        state.lease = Some(crate::admission::ApplicationLease::capture(root, anchor)?);
        Ok(())
    }
    pub(super) fn require_root(&self, root: &crate::admission::ApplicationRoot) -> Result<()> {
        let state = self
            .state
            .lock()
            .map_err(|_| "application lease unavailable")?;
        if state.closed {
            return Err("application lease owner closed");
        }
        if let Some(lease) = &state.lease {
            lease.require_root(root)?;
        }
        Ok(())
    }
    pub(super) fn require_current(&self) -> Result<()> {
        let state = self
            .state
            .lock()
            .map_err(|_| "application lease unavailable")?;
        if state.closed {
            return Err("application lease owner closed");
        }
        if let Some(lease) = &state.lease {
            lease.require_current()?;
        }
        Ok(())
    }
    pub(super) fn guard(self: &Arc<Self>, status: Arc<Mutex<Status>>) -> Guard {
        Guard {
            slot: self.clone(),
            status,
        }
    }
    #[cfg(test)]
    pub(super) fn hold_exit(&self) -> (mpsc::Receiver<()>, mpsc::SyncSender<()>) {
        let (entered, wait) = mpsc::sync_channel(0);
        let (release, resume) = mpsc::sync_channel(0);
        let mut gate = self.exit_gate.lock().unwrap();
        assert!(gate.is_none());
        *gate = Some((entered, resume));
        (wait, release)
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        #[cfg(test)]
        if let Some((entered, resume)) = self
            .slot
            .exit_gate
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = entered.send(());
            let _ = resume.recv_timeout(Duration::from_secs(10));
        }
        let lease = {
            let mut state = self.slot.state.lock().unwrap_or_else(|p| p.into_inner());
            state.closed = true;
            state.lease.take()
        };
        drop(lease);
        // A terminal observation guarantees that the worker's lock lease is
        // gone even when the public Node handle is still retained by a caller.
        self.status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .faulted = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::{ApplicationRoot, Binding, Kind};
    use std::{fs::OpenOptions, os::unix::fs::PermissionsExt};

    fn fixture() -> (tempfile::TempDir, ApplicationRoot, std::fs::File) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("application.sqlite");
        std::fs::write(&path, b"disposable lease fixture").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let application = std::fs::File::open(&path).unwrap();
        let root = ApplicationRoot::capture(
            &path,
            &application,
            Binding {
                version: 1,
                kind: Kind::Service,
                scope: "worker-lease-test".into(),
                node_id: 1,
                instance_id: "a".repeat(32),
            },
        )
        .unwrap();
        let anchor = path.with_extension("sqlite.lock");
        std::fs::write(&anchor, b"disposable nonempty lock anchor").unwrap();
        std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o600)).unwrap();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(anchor)
            .unwrap();
        fs2::FileExt::try_lock_exclusive(&file).unwrap();
        (dir, root, file)
    }
    #[test]
    fn worker_application_lease_survives_original_descriptor_and_releases_before_terminal_status() {
        let (_dir, root, file) = fixture();
        let slot = Arc::new(Slot::default());
        let status = Arc::new(Mutex::new(Status::default()));
        let guard = slot.guard(status.clone());
        slot.retain(&root, &file).unwrap();
        slot.retain(&root, &file).unwrap();
        drop(file);
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.path().with_extension("sqlite.lock"))
            .unwrap();
        assert!(fs2::FileExt::try_lock_exclusive(&contender).is_err());
        assert!(!status.lock().unwrap().faulted);
        drop(guard);
        assert!(status.lock().unwrap().faulted);
        fs2::FileExt::try_lock_exclusive(&contender).unwrap();
        assert_eq!(
            slot.retain(&root, &contender),
            Err("application lease owner closed")
        );
    }
    #[test]
    fn worker_application_lease_refuses_replaced_anchor_with_identical_bytes() {
        let (_dir, root, file) = fixture();
        let slot = Arc::new(Slot::default());
        let guard = slot.guard(Arc::new(Mutex::new(Status::default())));
        slot.retain(&root, &file).unwrap();
        let path = root.path().with_extension("sqlite.lock");
        let bytes = std::fs::read(&path).unwrap();
        std::fs::rename(&path, path.with_extension("retained-lock")).unwrap();
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            slot.require_current(),
            Err("application lock lease was replaced")
        );
        assert_eq!(
            slot.retain(&root, &file),
            Err("application lock lease was replaced")
        );
        drop(guard);
    }
}
