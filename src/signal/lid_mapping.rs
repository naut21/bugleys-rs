use crate::wa_binary::{
    is_hosted_lid_user, is_hosted_pn_user, is_lid_user, is_pn_user, jid_decode, jid_encode,
};
use lru::LruCache;
use std::num::NonZeroUsize;
use std::sync::Mutex;

/// Maps WhatsApp Phone Number (PN) JIDs and Local Identifier (LID) JIDs bidirectionally.
pub struct LidMappingStore {
    pn_to_lid: Mutex<LruCache<String, String>>,
    lid_to_pn: Mutex<LruCache<String, String>>,
}

impl Default for LidMappingStore {
    fn default() -> Self {
        Self::new(10_000)
    }
}

impl LidMappingStore {
    pub fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).expect("non-zero capacity");
        Self {
            pn_to_lid: Mutex::new(LruCache::new(cap)),
            lid_to_pn: Mutex::new(LruCache::new(cap)),
        }
    }

    pub fn store_lid_pn_mappings(&self, pairs: &[(String, String)]) {
        let mut p2l = self.pn_to_lid.lock().expect("lock poisoned");
        let mut l2p = self.lid_to_pn.lock().expect("lock poisoned");
        for (a, b) in pairs {
            let (lid, pn) = if is_lid_user(a) || is_hosted_lid_user(a) {
                (a, b)
            } else if is_lid_user(b) || is_hosted_lid_user(b) {
                (b, a)
            } else {
                continue;
            };
            if !(is_pn_user(pn) || is_hosted_pn_user(pn)) {
                continue;
            }
            if let (Some(lid_d), Some(pn_d)) = (jid_decode(lid), jid_decode(pn)) {
                p2l.put(pn_d.user.clone(), lid_d.user.clone());
                l2p.put(lid_d.user, pn_d.user);
            }
        }
    }

    pub fn get_lid_for_pn(&self, pn_jid: &str) -> Option<String> {
        let decoded = jid_decode(pn_jid)?;
        let lid_user = self
            .pn_to_lid
            .lock()
            .expect("lock poisoned")
            .get(&decoded.user)?
            .clone();
        let target_server = if is_hosted_pn_user(pn_jid) {
            "hosted.lid"
        } else {
            "lid"
        };
        Some(jid_encode(&lid_user, target_server, decoded.device, None))
    }

    pub fn get_pn_for_lid(&self, lid_jid: &str) -> Option<String> {
        let decoded = jid_decode(lid_jid)?;
        let pn_user = self
            .lid_to_pn
            .lock()
            .expect("lock poisoned")
            .get(&decoded.user)?
            .clone();
        let target_server = if is_hosted_lid_user(lid_jid) {
            "hosted"
        } else {
            "s.whatsapp.net"
        };
        Some(jid_encode(&pn_user, target_server, decoded.device, None))
    }
}
