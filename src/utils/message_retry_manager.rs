use lru::LruCache;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_RECENT_MESSAGE_CACHE_SIZE: usize = 256;
pub const RECREATE_SESSION_TIMEOUT_MS: u64 = 60 * 60 * 1000;
pub const MAX_WIRE_RETRY_COUNT: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RetryReason {
    UnknownError = 0,
    SignalErrorNoSession = 1,
    SignalErrorInvalidKey = 2,
    SignalErrorInvalidKeyId = 3,
    SignalErrorInvalidMessage = 4,
    SignalErrorInvalidSignature = 5,
    SignalErrorFutureMessage = 6,
    SignalErrorBadMac = 7,
    SignalErrorInvalidSession = 8,
    SignalErrorInvalidMsgKey = 9,
    BadBroadcastEphemeralSetting = 10,
    UnknownCompanionNoPrekey = 11,
    AdvFailure = 12,
    StatusRevokeDelay = 13,
}

impl RetryReason {
    pub fn is_mac_error(self) -> bool {
        matches!(
            self,
            Self::SignalErrorInvalidMessage | Self::SignalErrorBadMac
        )
    }
}

pub struct MessageRetryManager {
    pub max_msg_retry_count: usize,
    recent_messages: Mutex<LruCache<String, serde_json::Value>>,
    retry_counters: Mutex<LruCache<String, usize>>,
    resend_counters: Mutex<LruCache<String, usize>>,
    session_recreate_history: Mutex<HashMap<String, u64>>,
}

impl MessageRetryManager {
    pub fn new(max_msg_retry_count: usize, recent_cache_size: usize) -> Self {
        let recent_cap =
            NonZeroUsize::new(recent_cache_size.max(1)).expect("non-zero cache capacity");
        let counter_cap = NonZeroUsize::new(10_000).expect("non-zero counter capacity");
        Self {
            max_msg_retry_count,
            recent_messages: Mutex::new(LruCache::new(recent_cap)),
            retry_counters: Mutex::new(LruCache::new(counter_cap)),
            resend_counters: Mutex::new(LruCache::new(counter_cap)),
            session_recreate_history: Mutex::new(HashMap::new()),
        }
    }

    pub fn add_recent_message(&self, remote_jid: &str, id: &str, message: serde_json::Value) {
        let key = format!("{remote_jid}\0{id}");
        self.recent_messages
            .lock()
            .expect("lock poisoned")
            .put(key, message);
    }

    pub fn get_recent_message(&self, remote_jid: &str, id: &str) -> Option<serde_json::Value> {
        let key = format!("{remote_jid}\0{id}");
        self.recent_messages
            .lock()
            .expect("lock poisoned")
            .get(&key)
            .cloned()
    }

    pub fn increment_retry_count(&self, message_id: &str) -> usize {
        let mut map = self.retry_counters.lock().expect("lock poisoned");
        let next = map.get(message_id).copied().unwrap_or(0) + 1;
        map.put(message_id.to_string(), next);
        next
    }

    pub fn get_retry_count(&self, message_id: &str) -> usize {
        self.retry_counters
            .lock()
            .expect("lock poisoned")
            .get(message_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn has_exceeded_max_retries(&self, message_id: &str) -> bool {
        self.get_retry_count(message_id) >= self.max_msg_retry_count
    }

    pub fn clear_retry_count(&self, message_id: &str) {
        self.retry_counters
            .lock()
            .expect("lock poisoned")
            .pop(message_id);
    }

    pub fn find_recent_message_by_id(&self, id: &str) -> Option<(String, serde_json::Value)> {
        let suffix = format!("\0{id}");
        let mut cache = self.recent_messages.lock().expect("lock poisoned");
        let key = cache
            .iter()
            .rev()
            .find(|(k, _)| k.ends_with(&suffix))
            .map(|(k, _)| k.clone())?;
        let value = cache.get(&key).cloned()?;
        let remote_jid = key.strip_suffix(&suffix).unwrap_or_default().to_string();
        Some((remote_jid, value))
    }

    pub fn remove_recent_message(&self, remote_jid: &str, id: &str) {
        let key = format!("{remote_jid}\0{id}");
        self.recent_messages
            .lock()
            .expect("lock poisoned")
            .pop(&key);
    }

    pub fn mark_retry_success(&self, message_id: &str, remote_jid: &str) {
        self.clear_retry_count(message_id);
        if !remote_jid.ends_with("@g.us") {
            self.remove_recent_message(remote_jid, message_id);
        }
    }

    pub fn try_accept_resend(
        &self,
        message_id: &str,
        participant: &str,
        wire_count: usize,
        is_primary_id: bool,
    ) -> bool {
        if is_primary_id && wire_count > self.max_msg_retry_count.max(MAX_WIRE_RETRY_COUNT) {
            return false;
        }
        let key = format!("{message_id}:{participant}");
        let mut map = self.resend_counters.lock().expect("lock poisoned");
        let current = map.get(&key).copied().unwrap_or(0);
        if current >= self.max_msg_retry_count {
            return false;
        }
        map.put(key, current + 1);
        true
    }

    pub fn get_resend_count(&self, message_id: &str, participant: &str) -> usize {
        let key = format!("{message_id}:{participant}");
        self.resend_counters
            .lock()
            .expect("lock poisoned")
            .get(&key)
            .copied()
            .unwrap_or(0)
    }

    pub fn try_increment_incoming_retry(
        &self,
        message_id: &str,
        participant: &str,
    ) -> Option<usize> {
        let key = format!("{message_id}:{participant}");
        let mut map = self.retry_counters.lock().expect("lock poisoned");
        let current = map.get(&key).copied().unwrap_or(0);
        if current >= self.max_msg_retry_count {
            return None;
        }
        let next = current + 1;
        map.put(key, next);
        Some(next)
    }

    pub fn should_recreate_session(
        &self,
        jid: &str,
        has_session: bool,
        error_code: Option<u8>,
    ) -> bool {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mac_error = error_code.is_some_and(|code| {
            matches!(
                code,
                x if x == RetryReason::SignalErrorInvalidMessage as u8
                    || x == RetryReason::SignalErrorBadMac as u8
            )
        });
        let mut history = self.session_recreate_history.lock().expect("lock poisoned");
        if !has_session || mac_error {
            history.insert(jid.to_string(), now_ms);
            return true;
        }
        match history.get(jid) {
            Some(prev) if now_ms.saturating_sub(*prev) <= RECREATE_SESSION_TIMEOUT_MS => false,
            _ => {
                history.insert(jid.to_string(), now_ms);
                true
            }
        }
    }
}
