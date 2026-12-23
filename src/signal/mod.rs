pub mod group;
pub mod lid_mapping;
pub mod ratchet;
pub mod wire;

pub use group::{
    GroupCipherStore, SenderChainKey, SenderKeyDistributionMessage, SenderKeyMessage,
    SenderKeyName, SenderKeyRecord, SenderKeyState, SenderMessageKey,
};
pub use lid_mapping::LidMappingStore;
pub use ratchet::{
    DoubleRatchetSession, PendingPreKey, PreKeyBundle, SessionRecord, SessionStore,
    SignalCiphertext, SignalCiphertextType,
};
pub use wire::*;

use crate::error::Result;
use crate::utils::pre_key_manager::PreKeyManager;
use crate::wa_binary::jid_decode;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Serializable snapshot of all Signal 1:1 sessions, group SenderKeys, and one-time PreKeys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignalStateSnapshot {
    pub sessions: SessionStore,
    pub groups: GroupCipherStore,
    pub pre_keys: PreKeyManager,
}

/// Converts a WhatsApp JID into a Signal protocol address string (`user[.device]`).
pub fn jid_to_signal_protocol_address(jid: &str) -> String {
    if let Some(decoded) = jid_decode(jid) {
        let device = decoded.device.unwrap_or(0);
        if device > 0 {
            format!("{}.{device}", decoded.user)
        } else {
            format!("{}.0", decoded.user)
        }
    } else {
        jid.to_string()
    }
}

/// High-level Signal repository mirroring `lib/Signal/libsignal.js`.
pub struct SignalRepository {
    pub lid_mapping: Arc<LidMappingStore>,
    pub group_store: tokio::sync::Mutex<GroupCipherStore>,
    pub session_store: tokio::sync::Mutex<SessionStore>,
}

impl Default for SignalRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalRepository {
    pub fn new() -> Self {
        Self {
            lid_mapping: Arc::new(LidMappingStore::default()),
            group_store: tokio::sync::Mutex::new(GroupCipherStore::new()),
            session_store: tokio::sync::Mutex::new(SessionStore::new()),
        }
    }

    pub async fn create_sender_key_distribution(
        &self,
        group_id: &str,
        author_id: &str,
        device: u32,
    ) -> SenderKeyDistributionMessage {
        let name = SenderKeyName::new(group_id, author_id, device);
        self.group_store.lock().await.create_distribution(&name)
    }

    pub async fn process_sender_key_distribution(
        &self,
        group_id: &str,
        author_id: &str,
        device: u32,
        dist: &SenderKeyDistributionMessage,
    ) {
        let name = SenderKeyName::new(group_id, author_id, device);
        self.group_store
            .lock()
            .await
            .process_distribution(&name, dist);
    }

    pub async fn encrypt_group_message(
        &self,
        group_id: &str,
        author_id: &str,
        device: u32,
        data: &[u8],
    ) -> Result<SenderKeyMessage> {
        let name = SenderKeyName::new(group_id, author_id, device);
        self.group_store.lock().await.encrypt(&name, data)
    }

    pub async fn decrypt_group_message(
        &self,
        group_id: &str,
        author_id: &str,
        device: u32,
        msg: &SenderKeyMessage,
    ) -> Result<Vec<u8>> {
        let name = SenderKeyName::new(group_id, author_id, device);
        self.group_store.lock().await.decrypt(&name, msg)
    }
}
