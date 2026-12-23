use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, OwnedMutexGuard};

/// Deadlock-free multi-record lock manager mirroring `lib/Utils/lock-manager.js`.
/// Acquires record locks in deterministic lexicographical order.
#[derive(Clone, Default)]
pub struct LockManager {
    locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

impl LockManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn acquire_many(&self, mut keys: Vec<String>) -> Vec<OwnedMutexGuard<()>> {
        keys.sort();
        keys.dedup();
        let handles: Vec<Arc<Mutex<()>>> = {
            let mut map = self.locks.lock().await;
            keys.into_iter()
                .map(|k| {
                    map.entry(k)
                        .or_insert_with(|| Arc::new(Mutex::new(())))
                        .clone()
                })
                .collect()
        };
        let mut guards = Vec::with_capacity(handles.len());
        for handle in handles {
            guards.push(handle.lock_owned().await);
        }
        guards
    }

    pub async fn with_locks<F, Fut, T>(&self, keys: Vec<String>, f: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        let _guards = self.acquire_many(keys).await;
        f().await
    }
}
