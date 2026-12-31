//! Bounded coordination for parallel cryptography and exclusive lifecycle changes.
use crate::store::{Store, StoreResult};
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    sync::{LockResult, RwLock, RwLockWriteGuard},
};

/// Shared lifecycle admission plus fixed-size key-lock stripes. No per-key map
/// grows with untrusted requests. A stripe collision only reduces concurrency.
pub struct OperationGate {
    lifecycle: RwLock<()>,
    keys: [RwLock<()>; 256],
}
impl Default for OperationGate {
    fn default() -> Self {
        Self {
            lifecycle: RwLock::new(()),
            keys: std::array::from_fn(|_| RwLock::new(())),
        }
    }
}
impl OperationGate {
    /// Operators hold this exclusively while activating or clearing resident keys.
    pub fn write(&self) -> LockResult<RwLockWriteGuard<'_, ()>> {
        self.lifecycle.write()
    }

    /// Run one operation on a blocking worker. Never hold these guards over await.
    pub fn run<T>(
        &self,
        store: &Store,
        key: Option<(&str, &str)>,
        exclusive_key: bool,
        f: impl FnOnce() -> T,
    ) -> StoreResult<T> {
        let admission = self
            .lifecycle
            .read()
            .map_err(|_| "operation gate unavailable")?;
        if !store.is_available() || !store.cluster_customer_allowed() {
            return Err("sealed");
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            let lock = key.map(|identity| {
                let mut hash = DefaultHasher::new();
                identity.hash(&mut hash);
                &self.keys[(hash.finish() as usize) % self.keys.len()]
            });
            // Keep both optional guards in this scope through the operation,
            // including authorization, private-key copies and completion audit.
            let _exclusive = if exclusive_key {
                lock.map(|l| l.write().map_err(|_| "key gate unavailable"))
                    .transpose()?
            } else {
                None
            };
            let _shared = if !exclusive_key {
                lock.map(|l| l.read().map_err(|_| "key gate unavailable"))
                    .transpose()?
            } else {
                None
            };
            // A queued key operation may have waited while a seal began.
            if !store.is_available() || !store.cluster_customer_allowed() {
                return Err("sealed");
            }
            Ok(f())
        }));
        match result {
            Ok(value) => value,
            Err(payload) => {
                // Close admission before releasing our reader. Other operations
                // unwind/drain with their private copies before key removal.
                store.begin_fault();
                drop(admission);
                let _drain = self.write().unwrap_or_else(|p| p.into_inner());
                store.finish_seal();
                resume_unwind(payload)
            }
        }
    }
}
