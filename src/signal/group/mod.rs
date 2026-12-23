use crate::error::{BugleysError, Result};
use crate::utils::crypto::{
    aes_decrypt_with_iv, aes_encrypt_with_iv, hkdf, hmac_sign, random_bytes,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const CURRENT_VERSION: u8 = 3;
pub const SENDERKEY_TYPE: u8 = 4;
pub const SENDERKEY_DISTRIBUTION_TYPE: u8 = 5;

const MESSAGE_KEY_SEED: &[u8] = &[0x01];
const CHAIN_KEY_SEED: &[u8] = &[0x02];
const MAX_MESSAGE_KEYS: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SenderKeyName {
    pub group_id: String,
    pub sender_id: String,
    pub sender_device: u32,
}

impl SenderKeyName {
    pub fn new(
        group_id: impl Into<String>,
        sender_id: impl Into<String>,
        sender_device: u32,
    ) -> Self {
        Self {
            group_id: group_id.into(),
            sender_id: sender_id.into(),
            sender_device,
        }
    }

    pub fn serialize(&self) -> String {
        format!(
            "{}::{}::{}",
            self.group_id, self.sender_id, self.sender_device
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderMessageKey {
    pub iteration: u32,
    pub seed: Vec<u8>,
    pub iv: Vec<u8>,
    pub cipher_key: Vec<u8>,
}

impl SenderMessageKey {
    pub fn derive(iteration: u32, seed: Vec<u8>) -> Result<Self> {
        let derived = hkdf(&seed, 48, &[0u8; 32], b"WhisperGroup")?;
        Ok(Self {
            iteration,
            seed,
            iv: derived[..16].to_vec(),
            cipher_key: derived[16..48].to_vec(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderChainKey {
    pub iteration: u32,
    pub chain_key: Vec<u8>,
}

impl SenderChainKey {
    pub fn new(iteration: u32, chain_key: Vec<u8>) -> Self {
        Self {
            iteration,
            chain_key,
        }
    }

    pub fn get_sender_message_key(&self) -> Result<SenderMessageKey> {
        let seed = hmac_sign(MESSAGE_KEY_SEED, &self.chain_key);
        SenderMessageKey::derive(self.iteration, seed)
    }

    pub fn get_next(&self) -> Self {
        let next_key = hmac_sign(CHAIN_KEY_SEED, &self.chain_key);
        Self {
            iteration: self.iteration + 1,
            chain_key: next_key,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderKeyState {
    pub key_id: u32,
    pub sender_chain_key: SenderChainKey,
    pub signing_key_public: Vec<u8>,
    pub signing_key_private: Option<Vec<u8>>,
    pub sender_message_keys: Vec<SenderMessageKey>,
}

impl SenderKeyState {
    pub fn new(
        key_id: u32,
        iteration: u32,
        chain_key: Vec<u8>,
        signing_key_public: Vec<u8>,
        signing_key_private: Option<Vec<u8>>,
    ) -> Self {
        Self {
            key_id,
            sender_chain_key: SenderChainKey::new(iteration, chain_key),
            signing_key_public,
            signing_key_private,
            sender_message_keys: Vec::new(),
        }
    }

    pub fn has_sender_message_key(&self, iteration: u32) -> bool {
        self.sender_message_keys
            .iter()
            .any(|k| k.iteration == iteration)
    }

    pub fn add_sender_message_key(&mut self, key: SenderMessageKey) {
        self.sender_message_keys.push(key);
        if self.sender_message_keys.len() > MAX_MESSAGE_KEYS {
            self.sender_message_keys.remove(0);
        }
    }

    pub fn remove_sender_message_key(&mut self, iteration: u32) -> Option<SenderMessageKey> {
        let pos = self
            .sender_message_keys
            .iter()
            .position(|k| k.iteration == iteration)?;
        Some(self.sender_message_keys.remove(pos))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SenderKeyRecord {
    pub states: Vec<SenderKeyState>,
}

impl SenderKeyRecord {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    pub fn get_sender_key_state(&self, key_id: Option<u32>) -> Result<&SenderKeyState> {
        match key_id {
            None => self
                .states
                .first()
                .ok_or_else(|| BugleysError::Signal("no sender key state".to_string())),
            Some(id) => self
                .states
                .iter()
                .find(|s| s.key_id == id)
                .ok_or_else(|| BugleysError::Signal(format!("no sender key state for id {id}"))),
        }
    }

    pub fn get_sender_key_state_mut(&mut self, key_id: Option<u32>) -> Result<&mut SenderKeyState> {
        match key_id {
            None => self
                .states
                .first_mut()
                .ok_or_else(|| BugleysError::Signal("no sender key state".to_string())),
            Some(id) => self
                .states
                .iter_mut()
                .find(|s| s.key_id == id)
                .ok_or_else(|| BugleysError::Signal(format!("no sender key state for id {id}"))),
        }
    }

    pub fn set_sender_key_state(&mut self, state: SenderKeyState) {
        self.states.clear();
        self.states.push(state);
    }

    pub fn add_sender_key_state(&mut self, state: SenderKeyState) {
        self.states.insert(0, state);
        if self.states.len() > 5 {
            self.states.pop();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderKeyDistributionMessage {
    pub id: u32,
    pub iteration: u32,
    pub chain_key: Vec<u8>,
    pub signature_key: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderKeyMessage {
    pub id: u32,
    pub iteration: u32,
    pub ciphertext: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Manages group sender key creation, distribution, encryption, and decryption.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GroupCipherStore {
    records: HashMap<String, SenderKeyRecord>,
}

impl GroupCipherStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn has_record(&self, name: &SenderKeyName) -> bool {
        self.records
            .get(&name.serialize())
            .is_some_and(|r| !r.is_empty())
    }

    pub fn create_distribution(&mut self, name: &SenderKeyName) -> SenderKeyDistributionMessage {
        let key_id = (u32::from_le_bytes(random_bytes(4).try_into().unwrap())) & 0x7fff_ffff;
        let chain_key = random_bytes(32);
        let signing = crate::utils::crypto::Curve::generate_signing_key_pair();
        let state = SenderKeyState::new(
            key_id,
            0,
            chain_key.clone(),
            signing.public.clone(),
            Some(signing.private),
        );
        let record = self.records.entry(name.serialize()).or_default();
        record.set_sender_key_state(state);
        SenderKeyDistributionMessage {
            id: key_id,
            iteration: 0,
            chain_key,
            signature_key: signing.public,
        }
    }

    pub fn distribution_for(&self, name: &SenderKeyName) -> Option<SenderKeyDistributionMessage> {
        let record = self.records.get(&name.serialize())?;
        let state = record.get_sender_key_state(None).ok()?;
        state.signing_key_private.as_ref()?;
        Some(SenderKeyDistributionMessage {
            id: state.key_id,
            iteration: state.sender_chain_key.iteration,
            chain_key: state.sender_chain_key.chain_key.clone(),
            signature_key: state.signing_key_public.clone(),
        })
    }

    pub fn remove_record(&mut self, name: &SenderKeyName) -> bool {
        self.records.remove(&name.serialize()).is_some()
    }

    pub fn process_distribution(
        &mut self,
        name: &SenderKeyName,
        dist: &SenderKeyDistributionMessage,
    ) {
        let state = SenderKeyState::new(
            dist.id,
            dist.iteration,
            dist.chain_key.clone(),
            dist.signature_key.clone(),
            None,
        );
        let record = self.records.entry(name.serialize()).or_default();
        record.add_sender_key_state(state);
    }

    pub fn encrypt(&mut self, name: &SenderKeyName, plaintext: &[u8]) -> Result<SenderKeyMessage> {
        let record = self
            .records
            .get_mut(&name.serialize())
            .ok_or_else(|| BugleysError::Signal("no sender key record for group".to_string()))?;
        let state = record.get_sender_key_state_mut(None)?;
        let priv_key = state.signing_key_private.as_ref().ok_or_else(|| {
            BugleysError::Signal("missing sender signing private key".to_string())
        })?;
        let msg_key = state.sender_chain_key.get_sender_message_key()?;
        let ciphertext = aes_encrypt_with_iv(plaintext, &msg_key.cipher_key, &msg_key.iv)?;
        let mut to_sign = Vec::with_capacity(8 + ciphertext.len());
        to_sign.extend_from_slice(&state.key_id.to_be_bytes());
        to_sign.extend_from_slice(&msg_key.iteration.to_be_bytes());
        to_sign.extend_from_slice(&ciphertext);
        let signature = crate::utils::crypto::Curve::sign(priv_key, &to_sign)?;
        state.sender_chain_key = state.sender_chain_key.get_next();
        Ok(SenderKeyMessage {
            id: state.key_id,
            iteration: msg_key.iteration,
            ciphertext,
            signature,
        })
    }

    pub fn decrypt(&mut self, name: &SenderKeyName, msg: &SenderKeyMessage) -> Result<Vec<u8>> {
        let record = self
            .records
            .get_mut(&name.serialize())
            .ok_or_else(|| BugleysError::Signal("no sender key record for group".to_string()))?;
        let state = record.get_sender_key_state_mut(Some(msg.id))?;
        let mut to_verify = Vec::with_capacity(8 + msg.ciphertext.len());
        to_verify.extend_from_slice(&msg.id.to_be_bytes());
        to_verify.extend_from_slice(&msg.iteration.to_be_bytes());
        to_verify.extend_from_slice(&msg.ciphertext);
        if !crate::utils::crypto::Curve::verify(
            &state.signing_key_public,
            &to_verify,
            &msg.signature,
        ) {
            return Err(BugleysError::Signal(
                "invalid sender key message signature".to_string(),
            ));
        }

        let msg_key = if state.sender_chain_key.iteration > msg.iteration {
            state
                .remove_sender_message_key(msg.iteration)
                .ok_or_else(|| {
                    BugleysError::Signal(format!(
                        "received message with old counter: {}, {}",
                        state.sender_chain_key.iteration, msg.iteration
                    ))
                })?
        } else {
            if msg.iteration - state.sender_chain_key.iteration > MAX_MESSAGE_KEYS as u32 {
                return Err(BugleysError::Signal(
                    "over 2000 messages into the future".to_string(),
                ));
            }
            while state.sender_chain_key.iteration < msg.iteration {
                let skipped = state.sender_chain_key.get_sender_message_key()?;
                state.add_sender_message_key(skipped);
                state.sender_chain_key = state.sender_chain_key.get_next();
            }
            let current = state.sender_chain_key.get_sender_message_key()?;
            state.sender_chain_key = state.sender_chain_key.get_next();
            current
        };

        aes_decrypt_with_iv(&msg.ciphertext, &msg_key.cipher_key, &msg_key.iv)
    }

    /// Encrypts `plaintext` directly into Signal Protocol v3 `SenderKeyMessage` wire bytes (`[0x33] || proto || xeddsa_sig64`).
    pub fn encrypt_wire(&mut self, name: &SenderKeyName, plaintext: &[u8]) -> Result<Vec<u8>> {
        let record = self
            .records
            .get_mut(&name.serialize())
            .ok_or_else(|| BugleysError::Signal("no sender key record for group".to_string()))?;
        let state = record.get_sender_key_state_mut(None)?;
        let priv_key = state.signing_key_private.as_ref().ok_or_else(|| {
            BugleysError::Signal("missing sender signing private key".to_string())
        })?;
        let msg_key = state.sender_chain_key.get_sender_message_key()?;
        let ciphertext = aes_encrypt_with_iv(plaintext, &msg_key.cipher_key, &msg_key.iv)?;
        let wire = crate::signal::wire::encode_sender_key_message_wire(
            state.key_id,
            msg_key.iteration,
            &ciphertext,
            priv_key,
        )?;
        state.sender_chain_key = state.sender_chain_key.get_next();
        Ok(wire)
    }

    /// Verifies and decrypts Signal Protocol v3 `SenderKeyMessage` wire bytes (`type="skmsg"`).
    pub fn decrypt_wire(&mut self, name: &SenderKeyName, wire_bytes: &[u8]) -> Result<Vec<u8>> {
        let record = self
            .records
            .get_mut(&name.serialize())
            .ok_or_else(|| BugleysError::Signal("no sender key record for group".to_string()))?;
        // Peek key_id from protobuf field 1 to select the matching sender key state
        if wire_bytes.len() < 1 + crate::signal::wire::SENDER_KEY_SIG_LEN {
            return Err(BugleysError::Signal("SenderKeyMessage too short".into()));
        }
        let body_end = wire_bytes.len() - crate::signal::wire::SENDER_KEY_SIG_LEN;
        let mut key_id = 0u32;
        for f in crate::utils::proto_wire::read_fields(&wire_bytes[1..body_end])? {
            if let (1, crate::utils::proto_wire::WireValue::Varint(v)) = (f.field, f.value) {
                key_id = v as u32;
                break;
            }
        }
        let state = record.get_sender_key_state_mut(Some(key_id))?;
        let msg = crate::signal::wire::decode_sender_key_message_wire(
            wire_bytes,
            &state.signing_key_public,
        )?;

        let msg_key = if state.sender_chain_key.iteration > msg.iteration {
            state
                .remove_sender_message_key(msg.iteration)
                .ok_or_else(|| {
                    BugleysError::Signal(format!(
                        "received message with old counter: {}, {}",
                        state.sender_chain_key.iteration, msg.iteration
                    ))
                })?
        } else {
            if msg.iteration - state.sender_chain_key.iteration > MAX_MESSAGE_KEYS as u32 {
                return Err(BugleysError::Signal(
                    "over 2000 messages into the future".to_string(),
                ));
            }
            while state.sender_chain_key.iteration < msg.iteration {
                let skipped = state.sender_chain_key.get_sender_message_key()?;
                state.add_sender_message_key(skipped);
                state.sender_chain_key = state.sender_chain_key.get_next();
            }
            let current = state.sender_chain_key.get_sender_message_key()?;
            state.sender_chain_key = state.sender_chain_key.get_next();
            current
        };

        aes_decrypt_with_iv(&msg.ciphertext, &msg_key.cipher_key, &msg_key.iv)
    }
}
