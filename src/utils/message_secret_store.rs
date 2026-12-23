use lru::LruCache;
use std::num::NonZeroUsize;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessageSecret {
    pub secret: Vec<u8>,
    pub sender_jid: String,
    pub remote_jid: String,
    pub message_id: String,
}

/// Bounded LRU store for message secrets used by polls, event responses, and bot messages.
pub struct MessageSecretStore {
    entries: Mutex<LruCache<String, StoredMessageSecret>>,
}

impl Default for MessageSecretStore {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl MessageSecretStore {
    pub fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).expect("non-zero capacity");
        Self {
            entries: Mutex::new(LruCache::new(cap)),
        }
    }

    fn key(remote_jid: &str, message_id: &str) -> String {
        format!("{remote_jid}\0{message_id}")
    }

    pub fn put(&self, entry: StoredMessageSecret) {
        let k = Self::key(&entry.remote_jid, &entry.message_id);
        self.entries.lock().expect("lock poisoned").put(k, entry);
    }

    pub fn get(&self, remote_jid: &str, message_id: &str) -> Option<StoredMessageSecret> {
        let k = Self::key(remote_jid, message_id);
        self.entries.lock().expect("lock poisoned").get(&k).cloned()
    }

    pub fn remove(&self, remote_jid: &str, message_id: &str) -> Option<StoredMessageSecret> {
        let k = Self::key(remote_jid, message_id);
        self.entries.lock().expect("lock poisoned").pop(&k)
    }
}
