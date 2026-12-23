use crate::defaults::{INITIAL_PREKEY_COUNT, MIN_PREKEY_COUNT};
use crate::types::KeyPair;
use crate::utils::crypto::Curve;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Manages generation, storage, and upload threshold checks for Signal one-time pre-keys.
/// Mirrors `lib/Utils/pre-key-manager.js`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreKeyManager {
    pub next_pre_key_id: u32,
    pub pre_keys: HashMap<u32, KeyPair>,
}

impl Default for PreKeyManager {
    fn default() -> Self {
        Self::new(1)
    }
}

impl PreKeyManager {
    pub fn new(start_id: u32) -> Self {
        Self {
            next_pre_key_id: start_id.max(1),
            pre_keys: HashMap::new(),
        }
    }

    pub fn needs_upload(server_pre_key_count: usize) -> bool {
        server_pre_key_count <= MIN_PREKEY_COUNT
    }

    pub fn recommended_upload_count(server_pre_key_count: usize) -> usize {
        INITIAL_PREKEY_COUNT.saturating_sub(server_pre_key_count)
    }

    pub fn generate_pre_keys(&mut self, count: usize) -> Vec<(u32, KeyPair)> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let id = self.next_pre_key_id;
            self.next_pre_key_id += 1;
            let kp = Curve::generate_key_pair();
            self.pre_keys.insert(id, kp.clone());
            out.push((id, kp));
        }
        out
    }

    pub fn take_pre_key(&mut self, id: u32) -> Option<KeyPair> {
        self.pre_keys.remove(&id)
    }
}
