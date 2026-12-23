use crate::error::{BugleysError, Result};
use crate::types::KeyPair;
use crate::utils::crypto::{aes_decrypt_with_iv, aes_encrypt_with_iv, hkdf, hmac_sign, Curve};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const MAX_SKIPPED_MESSAGE_KEYS: usize = 2000;
const WHISPER_TEXT_INFO: &[u8] = b"WhisperText";
const WHISPER_RATCHET_INFO: &[u8] = b"WhisperRatchet";
const WHISPER_MESSAGE_KEYS_INFO: &[u8] = b"WhisperMessageKeys";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalCiphertextType {
    /// PreKeyWhisperMessage (first message establishing a session).
    PreKey = 3,
    /// WhisperMessage (subsequent messages in an established session).
    Whisper = 1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreKeyBundle {
    pub registration_id: u32,
    pub identity_key: Vec<u8>,
    pub signed_pre_key_id: u32,
    pub signed_pre_key: Vec<u8>,
    pub signed_pre_key_signature: Vec<u8>,
    pub pre_key_id: Option<u32>,
    pub pre_key: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalCiphertext {
    pub message_type: SignalCiphertextType,
    pub dh_public: Vec<u8>,
    pub previous_chain_len: u32,
    pub message_number: u32,
    pub ciphertext: Vec<u8>,
    pub mac: Vec<u8>,
    pub base_key: Option<Vec<u8>>,
    pub identity_key: Option<Vec<u8>>,
    pub pre_key_id: Option<u32>,
    pub signed_pre_key_id: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoubleRatchetSession {
    pub remote_identity_key: Vec<u8>,
    pub root_key: Vec<u8>,
    pub dh_sending: KeyPair,
    pub dh_receiving: Option<Vec<u8>>,
    pub send_chain_key: Vec<u8>,
    pub recv_chain_key: Option<Vec<u8>>,
    pub send_number: u32,
    pub recv_number: u32,
    pub previous_send_number: u32,
    pub skipped_keys: HashMap<String, Vec<u8>>,
    pub pending_pre_key: Option<PendingPreKey>,
    #[serde(default)]
    pub remote_registration_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPreKey {
    pub base_key: Vec<u8>,
    pub local_identity_key: Vec<u8>,
    pub pre_key_id: Option<u32>,
    pub signed_pre_key_id: u32,
}

fn kdf_rk(root_key: &[u8], dh_out: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let okm = hkdf(dh_out, 64, root_key, WHISPER_RATCHET_INFO)?;
    Ok((okm[..32].to_vec(), okm[32..64].to_vec()))
}

fn kdf_ck(chain_key: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let next_ck = hmac_sign(&[0x02], chain_key);
    let msg_key = hmac_sign(&[0x01], chain_key);
    (next_ck, msg_key)
}

fn derive_message_secrets(msg_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let okm = hkdf(msg_key, 80, &[0u8; 32], WHISPER_MESSAGE_KEYS_INFO)?;
    Ok((
        okm[..32].to_vec(),
        okm[32..64].to_vec(),
        okm[64..80].to_vec(),
    ))
}

fn compute_mac(
    mac_key: &[u8],
    dh_public: &[u8],
    prev_len: u32,
    msg_num: u32,
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut data = Vec::with_capacity(dh_public.len() + 8 + ciphertext.len());
    data.extend_from_slice(dh_public);
    data.extend_from_slice(&prev_len.to_be_bytes());
    data.extend_from_slice(&msg_num.to_be_bytes());
    data.extend_from_slice(ciphertext);
    hmac_sign(&data, mac_key)[..8].to_vec()
}

fn skipped_key_id(dh_public: &[u8], msg_num: u32) -> String {
    format!("{}:{msg_num}", hex::encode(dh_public))
}

impl DoubleRatchetSession {
    /// Initiates a 1:1 X3DH + Double Ratchet session from a remote [`PreKeyBundle`].
    pub fn init_outgoing(local_identity_dh: &KeyPair, bundle: &PreKeyBundle) -> Result<Self> {
        let signed = crate::utils::crypto::generate_signal_pub_key(&bundle.signed_pre_key);
        if !Curve::verify(
            &bundle.identity_key,
            &signed,
            &bundle.signed_pre_key_signature,
        ) {
            return Err(BugleysError::Signal(
                "Invalid signed pre-key signature".into(),
            ));
        }
        let base_key = Curve::generate_key_pair();
        let mut dh_concat = Vec::with_capacity(160);
        dh_concat.extend_from_slice(&[0xffu8; 32]);
        dh_concat.extend_from_slice(&Curve::shared_key(
            &local_identity_dh.private,
            &bundle.signed_pre_key,
        )?);
        dh_concat.extend_from_slice(&Curve::shared_key(&base_key.private, &bundle.identity_key)?);
        dh_concat.extend_from_slice(&Curve::shared_key(
            &base_key.private,
            &bundle.signed_pre_key,
        )?);
        if let Some(opk) = &bundle.pre_key {
            dh_concat.extend_from_slice(&Curve::shared_key(&base_key.private, opk)?);
        }

        let master = hkdf(&dh_concat, 64, &[0u8; 32], WHISPER_TEXT_INFO)?;
        let initial_rk = &master[..32];

        let dh_sending = Curve::generate_key_pair();
        let dh_out = Curve::shared_key(&dh_sending.private, &bundle.signed_pre_key)?;
        let (root_key, send_chain_key) = kdf_rk(initial_rk, &dh_out)?;

        Ok(Self {
            remote_identity_key: bundle.identity_key.clone(),
            root_key,
            dh_sending,
            dh_receiving: Some(bundle.signed_pre_key.clone()),
            send_chain_key,
            recv_chain_key: None,
            send_number: 0,
            recv_number: 0,
            previous_send_number: 0,
            skipped_keys: HashMap::new(),
            pending_pre_key: Some(PendingPreKey {
                base_key: base_key.public,
                local_identity_key: local_identity_dh.public.clone(),
                pre_key_id: bundle.pre_key_id,
                signed_pre_key_id: bundle.signed_pre_key_id,
            }),
            remote_registration_id: bundle.registration_id,
        })
    }

    /// Initializes the responder side of a 1:1 X3DH + Double Ratchet session upon receiving a `PreKey` message.
    pub fn init_incoming(
        local_identity_dh: &KeyPair,
        local_signed_pre_key: &KeyPair,
        local_one_time_pre_key: Option<&KeyPair>,
        remote_identity_key: &[u8],
        remote_base_key: &[u8],
    ) -> Result<Self> {
        let mut dh_concat = Vec::with_capacity(160);
        dh_concat.extend_from_slice(&[0xffu8; 32]);
        dh_concat.extend_from_slice(&Curve::shared_key(
            &local_signed_pre_key.private,
            remote_identity_key,
        )?);
        dh_concat.extend_from_slice(&Curve::shared_key(
            &local_identity_dh.private,
            remote_base_key,
        )?);
        dh_concat.extend_from_slice(&Curve::shared_key(
            &local_signed_pre_key.private,
            remote_base_key,
        )?);
        if let Some(opk) = local_one_time_pre_key {
            dh_concat.extend_from_slice(&Curve::shared_key(&opk.private, remote_base_key)?);
        }

        let master = hkdf(&dh_concat, 64, &[0u8; 32], WHISPER_TEXT_INFO)?;
        let root_key = master[..32].to_vec();

        Ok(Self {
            remote_identity_key: remote_identity_key.to_vec(),
            root_key,
            dh_sending: local_signed_pre_key.clone(),
            dh_receiving: None,
            send_chain_key: vec![0u8; 32],
            recv_chain_key: None,
            send_number: 0,
            recv_number: 0,
            previous_send_number: 0,
            skipped_keys: HashMap::new(),
            pending_pre_key: None,
            remote_registration_id: 0,
        })
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<SignalCiphertext> {
        let (next_ck, msg_key) = kdf_ck(&self.send_chain_key);
        self.send_chain_key = next_ck;
        let (cipher_key, mac_key, iv) = derive_message_secrets(&msg_key)?;
        let ciphertext = aes_encrypt_with_iv(plaintext, &cipher_key, &iv)?;
        let msg_num = self.send_number;
        self.send_number += 1;
        let mac = compute_mac(
            &mac_key,
            &self.dh_sending.public,
            self.previous_send_number,
            msg_num,
            &ciphertext,
        );
        let (message_type, base_key, identity_key, pre_key_id, signed_pre_key_id) =
            if let Some(pending) = &self.pending_pre_key {
                (
                    SignalCiphertextType::PreKey,
                    Some(pending.base_key.clone()),
                    Some(pending.local_identity_key.clone()),
                    pending.pre_key_id,
                    Some(pending.signed_pre_key_id),
                )
            } else {
                (SignalCiphertextType::Whisper, None, None, None, None)
            };

        Ok(SignalCiphertext {
            message_type,
            dh_public: self.dh_sending.public.clone(),
            previous_chain_len: self.previous_send_number,
            message_number: msg_num,
            ciphertext,
            mac,
            base_key,
            identity_key,
            pre_key_id,
            signed_pre_key_id,
        })
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<()> {
        if until.saturating_sub(self.recv_number) >= MAX_SKIPPED_MESSAGE_KEYS as u32 {
            return Err(BugleysError::Signal(
                "over 2000 messages into the future".to_string(),
            ));
        }
        if let (Some(dh_recv), Some(mut ck)) =
            (self.dh_receiving.clone(), self.recv_chain_key.clone())
        {
            while self.recv_number < until {
                let (next_ck, msg_key) = kdf_ck(&ck);
                ck = next_ck;
                self.skipped_keys
                    .insert(skipped_key_id(&dh_recv, self.recv_number), msg_key);
                self.recv_number += 1;
            }
            self.recv_chain_key = Some(ck);
        }
        Ok(())
    }

    fn dh_ratchet(&mut self, remote_dh: &[u8]) -> Result<()> {
        self.previous_send_number = self.send_number;
        self.send_number = 0;
        self.recv_number = 0;
        self.dh_receiving = Some(remote_dh.to_vec());

        let dh_recv = Curve::shared_key(&self.dh_sending.private, remote_dh)?;
        let (rk1, recv_ck) = kdf_rk(&self.root_key, &dh_recv)?;
        self.root_key = rk1;
        self.recv_chain_key = Some(recv_ck);

        self.dh_sending = Curve::generate_key_pair();
        let dh_send = Curve::shared_key(&self.dh_sending.private, remote_dh)?;
        let (rk2, send_ck) = kdf_rk(&self.root_key, &dh_send)?;
        self.root_key = rk2;
        self.send_chain_key = send_ck;
        Ok(())
    }

    pub fn decrypt(&mut self, msg: &SignalCiphertext) -> Result<Vec<u8>> {
        let mut candidate = self.clone();
        let plaintext = candidate.decrypt_candidate(msg)?;
        *self = candidate;
        Ok(plaintext)
    }

    fn decrypt_candidate(&mut self, msg: &SignalCiphertext) -> Result<Vec<u8>> {
        let sk_id = skipped_key_id(&msg.dh_public, msg.message_number);
        if let Some(msg_key) = self.skipped_keys.remove(&sk_id) {
            return open_with_msg_key(&msg_key, msg);
        }

        if self.dh_receiving.as_deref() != Some(msg.dh_public.as_slice()) {
            self.skip_message_keys(msg.previous_chain_len)?;
            self.dh_ratchet(&msg.dh_public)?;
        }
        if msg.message_number < self.recv_number {
            return Err(BugleysError::Signal("Duplicate Signal message".into()));
        }
        self.skip_message_keys(msg.message_number)?;

        let recv_ck = self
            .recv_chain_key
            .as_ref()
            .ok_or_else(|| BugleysError::Signal("missing receive chain key".to_string()))?;
        let (next_ck, msg_key) = kdf_ck(recv_ck);
        self.recv_chain_key = Some(next_ck);
        self.recv_number = self
            .recv_number
            .checked_add(1)
            .ok_or_else(|| BugleysError::Signal("Receive counter exhausted".into()))?;
        self.pending_pre_key = None;

        open_with_msg_key(&msg_key, msg)
    }

    /// Encrypts `plaintext` directly into Signal Protocol v3 wire bytes (`pkmsg` or `msg`).
    /// Returns `(enc_type, wire_bytes)` where `enc_type` is `"pkmsg"` or `"msg"`.
    pub fn encrypt_wire(
        &mut self,
        plaintext: &[u8],
        local_identity_pub: &[u8],
        local_registration_id: u32,
    ) -> Result<(&'static str, Vec<u8>)> {
        let (next_ck, msg_key) = kdf_ck(&self.send_chain_key);
        self.send_chain_key = next_ck;
        let (cipher_key, mac_key, iv) = derive_message_secrets(&msg_key)?;
        let ciphertext = aes_encrypt_with_iv(plaintext, &cipher_key, &iv)?;
        let msg_num = self.send_number;
        self.send_number = self
            .send_number
            .checked_add(1)
            .ok_or_else(|| BugleysError::Signal("Send counter exhausted".into()))?;

        let whisper_bytes = crate::signal::wire::encode_whisper_message(
            &self.dh_sending.public,
            msg_num,
            self.previous_send_number,
            &ciphertext,
            &mac_key,
            local_identity_pub,
            &self.remote_identity_key,
        );

        if let Some(pending) = &self.pending_pre_key {
            let pk_bytes = crate::signal::wire::encode_pre_key_whisper_message(
                &crate::signal::wire::WirePreKeyWhisperMessage {
                    registration_id: local_registration_id,
                    pre_key_id: pending.pre_key_id,
                    signed_pre_key_id: pending.signed_pre_key_id,
                    base_key: pending.base_key.clone(),
                    identity_key: pending.local_identity_key.clone(),
                    message: whisper_bytes,
                },
            );
            Ok(("pkmsg", pk_bytes))
        } else {
            Ok(("msg", whisper_bytes))
        }
    }

    /// Decrypts a Signal Protocol v3 `WhisperMessage` (`type="msg"`) wire payload,
    /// verifying the Signal v3 HMAC-SHA256 over `(remote_identity || local_identity || body)`.
    pub fn decrypt_whisper_wire(
        &mut self,
        whisper_bytes: &[u8],
        local_identity_pub: &[u8],
    ) -> Result<Vec<u8>> {
        let mut candidate = self.clone();
        let plaintext =
            candidate.decrypt_whisper_wire_candidate(whisper_bytes, local_identity_pub)?;
        *self = candidate;
        Ok(plaintext)
    }

    fn decrypt_whisper_wire_candidate(
        &mut self,
        whisper_bytes: &[u8],
        local_identity_pub: &[u8],
    ) -> Result<Vec<u8>> {
        let wire = crate::signal::wire::decode_whisper_message(whisper_bytes)?;
        let ratchet_pub = crate::utils::crypto::strip_signal_pub_key(&wire.ratchet_key)?;

        let sk_id = skipped_key_id(&ratchet_pub, wire.counter);
        let msg_key = if let Some(mk) = self.skipped_keys.remove(&sk_id) {
            mk
        } else {
            if self.dh_receiving.as_deref() != Some(ratchet_pub.as_slice()) {
                self.skip_message_keys(wire.previous_counter)?;
                self.dh_ratchet(&ratchet_pub)?;
            }
            if wire.counter < self.recv_number {
                return Err(BugleysError::Signal("Duplicate Signal message".into()));
            }
            self.skip_message_keys(wire.counter)?;
            let recv_ck = self
                .recv_chain_key
                .as_ref()
                .ok_or_else(|| BugleysError::Signal("missing receive chain key".to_string()))?;
            let (next_ck, mk) = kdf_ck(recv_ck);
            self.recv_chain_key = Some(next_ck);
            self.recv_number = self
                .recv_number
                .checked_add(1)
                .ok_or_else(|| BugleysError::Signal("Receive counter exhausted".into()))?;
            self.pending_pre_key = None;
            mk
        };

        let (cipher_key, mac_key, iv) = derive_message_secrets(&msg_key)?;
        let expected = crate::signal::wire::compute_whisper_mac(
            &mac_key,
            &self.remote_identity_key,
            local_identity_pub,
            &wire.mac_body,
        );
        if expected != wire.mac {
            return Err(BugleysError::Signal(
                "Bad MAC on Signal WhisperMessage".to_string(),
            ));
        }
        aes_decrypt_with_iv(&wire.ciphertext, &cipher_key, &iv)
    }
}

fn open_with_msg_key(msg_key: &[u8], msg: &SignalCiphertext) -> Result<Vec<u8>> {
    let (cipher_key, mac_key, iv) = derive_message_secrets(msg_key)?;
    let expected = compute_mac(
        &mac_key,
        &msg.dh_public,
        msg.previous_chain_len,
        msg.message_number,
        &msg.ciphertext,
    );
    if expected != msg.mac {
        return Err(BugleysError::Signal(
            "Bad MAC on Signal message".to_string(),
        ));
    }
    aes_decrypt_with_iv(&msg.ciphertext, &cipher_key, &iv)
}

const ARCHIVED_STATES_MAX_LENGTH: usize = 40;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub active: DoubleRatchetSession,
    #[serde(default)]
    pub previous: Vec<DoubleRatchetSession>,
}

/// 1:1 Signal session store indexed by Signal protocol address, retaining archived previous
/// sessions so delayed messages after a session reset can still be decrypted.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionStore {
    sessions: HashMap<String, SessionRecord>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, addr: impl Into<String>, session: DoubleRatchetSession) {
        let addr = addr.into();
        if let Some(existing) = self.sessions.get_mut(&addr) {
            let prev = std::mem::replace(&mut existing.active, session);
            existing.previous.insert(0, prev);
            if existing.previous.len() > ARCHIVED_STATES_MAX_LENGTH {
                existing.previous.truncate(ARCHIVED_STATES_MAX_LENGTH);
            }
        } else {
            self.sessions.insert(
                addr,
                SessionRecord {
                    active: session,
                    previous: Vec::new(),
                },
            );
        }
    }

    pub fn get(&self, addr: &str) -> Option<&DoubleRatchetSession> {
        self.sessions.get(addr).map(|r| &r.active)
    }

    pub fn get_mut(&mut self, addr: &str) -> Option<&mut DoubleRatchetSession> {
        self.sessions.get_mut(addr).map(|r| &mut r.active)
    }

    pub fn get_record(&self, addr: &str) -> Option<&SessionRecord> {
        self.sessions.get(addr)
    }

    pub fn remove(&mut self, addr: &str) -> Option<DoubleRatchetSession> {
        self.sessions.remove(addr).map(|r| r.active)
    }

    pub fn migrate_session(&mut self, from_addr: &str, to_addr: &str) -> bool {
        if let Some(rec) = self.sessions.remove(from_addr) {
            self.sessions.insert(to_addr.to_string(), rec);
            true
        } else {
            false
        }
    }

    /// Tries decrypting with the active session first, then falls back through archived previous
    /// sessions for delayed/out-of-order messages across session resets.
    pub fn decrypt_whisper_wire_with_fallback(
        &mut self,
        addr: &str,
        whisper_bytes: &[u8],
        local_identity_pub: &[u8],
    ) -> Result<Vec<u8>> {
        let rec = self
            .sessions
            .get_mut(addr)
            .ok_or_else(|| BugleysError::Signal(format!("No session record for {addr}")))?;
        if let Ok(pt) = rec
            .active
            .decrypt_whisper_wire(whisper_bytes, local_identity_pub)
        {
            return Ok(pt);
        }
        for prev in &mut rec.previous {
            if let Ok(pt) = prev.decrypt_whisper_wire(whisper_bytes, local_identity_pub) {
                return Ok(pt);
            }
        }
        Err(BugleysError::Signal(format!(
            "Bad MAC on Signal WhisperMessage for {addr}"
        )))
    }
}
