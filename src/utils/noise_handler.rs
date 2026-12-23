use crate::defaults::NOISE_MODE;
use crate::error::{BugleysError, Result};
use crate::types::KeyPair;
use crate::utils::crypto::{aes_decrypt_gcm, aes_encrypt_gcm, hkdf, sha256, Curve};
use crate::wa_binary::{decode_binary_node, BinaryNode};

pub const IV_LENGTH: usize = 12;

/// Generates a 12-byte big-endian counter IV for Noise AES-GCM frames.
pub fn iv_for_counter(counter: u32) -> [u8; IV_LENGTH] {
    let mut iv = [0u8; IV_LENGTH];
    iv[8..12].copy_from_slice(&counter.to_be_bytes());
    iv
}

/// Decoded frame returned from [`NoiseHandler::decode_frame`].
#[derive(Debug, Clone)]
pub enum NoiseFrame {
    Raw(Vec<u8>),
    Node(BinaryNode),
}

/// Implements WhatsApp's `Noise_XX_25519_AESGCM_SHA256` handshake and framing protocol.
pub struct NoiseHandler {
    ephemeral_key_pair: KeyPair,
    noise_header: Vec<u8>,
    routing_info: Option<Vec<u8>>,
    hash: Vec<u8>,
    salt: Vec<u8>,
    enc_key: Vec<u8>,
    dec_key: Vec<u8>,
    read_counter: u32,
    write_counter: u32,
    sent_intro: bool,
    is_finished: bool,
    in_bytes: Vec<u8>,
}

impl NoiseHandler {
    pub fn new(
        ephemeral_key_pair: KeyPair,
        noise_header: &[u8],
        routing_info: Option<Vec<u8>>,
    ) -> Self {
        let initial_hash = if NOISE_MODE.len() == 32 {
            NOISE_MODE.to_vec()
        } else {
            sha256(NOISE_MODE)
        };
        let mut handler = Self {
            ephemeral_key_pair,
            noise_header: noise_header.to_vec(),
            routing_info,
            hash: initial_hash.clone(),
            salt: initial_hash.clone(),
            enc_key: initial_hash.clone(),
            dec_key: initial_hash,
            read_counter: 0,
            write_counter: 0,
            sent_intro: false,
            is_finished: false,
            in_bytes: Vec::new(),
        };
        handler.authenticate(noise_header);
        let pub_key = handler.ephemeral_key_pair.public.clone();
        handler.authenticate(&pub_key);
        handler
    }

    pub fn is_finished(&self) -> bool {
        self.is_finished
    }

    pub fn authenticate(&mut self, data: &[u8]) {
        if !self.is_finished {
            let mut combined = Vec::with_capacity(self.hash.len() + data.len());
            combined.extend_from_slice(&self.hash);
            combined.extend_from_slice(data);
            self.hash = sha256(&combined);
        }
    }

    pub fn mix_into_key(&mut self, data: &[u8]) -> Result<()> {
        let okm = hkdf(data, 64, &self.salt, &[])?;
        self.salt = okm[..32].to_vec();
        self.enc_key = okm[32..64].to_vec();
        self.dec_key = okm[32..64].to_vec();
        self.read_counter = 0;
        self.write_counter = 0;
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let iv = iv_for_counter(self.write_counter);
        let result = aes_encrypt_gcm(plaintext, &self.enc_key, &iv, &self.hash)?;
        self.write_counter = self.write_counter.wrapping_add(1);
        self.authenticate(&result);
        Ok(result)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let iv = iv_for_counter(if self.is_finished {
            self.read_counter
        } else {
            self.write_counter
        });
        let result = aes_decrypt_gcm(ciphertext, &self.dec_key, &iv, &self.hash)?;
        if self.is_finished {
            self.read_counter = self.read_counter.wrapping_add(1);
        } else {
            self.write_counter = self.write_counter.wrapping_add(1);
        }
        self.authenticate(ciphertext);
        Ok(result)
    }

    /// Transitions from handshake state to transport state (client/initiator role).
    pub fn finish_init(&mut self) -> Result<()> {
        let okm = hkdf(&[], 64, &self.salt, &[])?;
        self.enc_key = okm[..32].to_vec();
        self.dec_key = okm[32..64].to_vec();
        self.hash.clear();
        self.read_counter = 0;
        self.write_counter = 0;
        self.is_finished = true;
        Ok(())
    }

    /// Transitions from handshake state to transport state (server/responder role).
    pub fn finish_init_responder(&mut self) -> Result<()> {
        let okm = hkdf(&[], 64, &self.salt, &[])?;
        self.enc_key = okm[32..64].to_vec();
        self.dec_key = okm[..32].to_vec();
        self.hash.clear();
        self.read_counter = 0;
        self.write_counter = 0;
        self.is_finished = true;
        Ok(())
    }

    /// Performs the Noise XX responder verification and produces `(encrypted_client_static, server_static, cert_payload)`.
    pub fn process_handshake_with_static(
        &mut self,
        server_ephemeral: &[u8],
        server_static_encrypted: &[u8],
        server_payload_encrypted: &[u8],
        noise_key: &KeyPair,
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        if server_ephemeral.is_empty()
            || server_static_encrypted.is_empty()
            || server_payload_encrypted.is_empty()
        {
            return Err(BugleysError::boom(400, "invalid noise server hello"));
        }
        self.authenticate(server_ephemeral);
        let shared_ee = Curve::shared_key(&self.ephemeral_key_pair.private, server_ephemeral)?;
        self.mix_into_key(&shared_ee)?;
        let server_static = self.decrypt(server_static_encrypted)?;
        let shared_es = Curve::shared_key(&self.ephemeral_key_pair.private, &server_static)?;
        self.mix_into_key(&shared_es)?;
        let cert_payload = self.decrypt(server_payload_encrypted)?;
        let encrypted_key = self.encrypt(&noise_key.public)?;
        let shared_se = Curve::shared_key(&noise_key.private, server_ephemeral)?;
        self.mix_into_key(&shared_se)?;
        Ok((encrypted_key, server_static, cert_payload))
    }

    /// Performs the Noise XX responder verification and produces `(encrypted_client_static, cert_payload)`.
    pub fn process_handshake(
        &mut self,
        server_ephemeral: &[u8],
        server_static_encrypted: &[u8],
        server_payload_encrypted: &[u8],
        noise_key: &KeyPair,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let (enc_key, _server_static, cert_payload) = self.process_handshake_with_static(
            server_ephemeral,
            server_static_encrypted,
            server_payload_encrypted,
            noise_key,
        )?;
        Ok((enc_key, cert_payload))
    }

    /// Frames a payload with the optional routing/WA intro header and 3-byte big-endian length prefix.
    pub fn encode_frame(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let payload = if self.is_finished {
            self.encrypt(data)?
        } else {
            data.to_vec()
        };

        let mut intro = Vec::new();
        if !self.sent_intro {
            if let Some(routing) = &self.routing_info {
                intro.extend_from_slice(b"ED\x00\x01");
                intro.push(((routing.len() >> 16) & 0xff) as u8);
                intro.push(((routing.len() >> 8) & 0xff) as u8);
                intro.push((routing.len() & 0xff) as u8);
                intro.extend_from_slice(routing);
            }
            intro.extend_from_slice(&self.noise_header);
            self.sent_intro = true;
        }

        let len = payload.len();
        if len >= (1 << 24) {
            return Err(BugleysError::Crypto(format!(
                "noise frame too large: {len}"
            )));
        }
        let mut frame = Vec::with_capacity(intro.len() + 3 + len);
        frame.extend_from_slice(&intro);
        frame.push(((len >> 16) & 0xff) as u8);
        frame.push(((len >> 8) & 0xff) as u8);
        frame.push((len & 0xff) as u8);
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    /// Appends raw bytes from the transport and yields all complete decoded frames.
    pub fn decode_frame(&mut self, data: &[u8]) -> Result<Vec<NoiseFrame>> {
        self.in_bytes.extend_from_slice(data);
        let mut frames = Vec::new();
        while self.in_bytes.len() >= 3 {
            let size = (usize::from(self.in_bytes[0]) << 16)
                | (usize::from(self.in_bytes[1]) << 8)
                | usize::from(self.in_bytes[2]);
            if self.in_bytes.len() < 3 + size {
                break;
            }
            let raw: Vec<u8> = self.in_bytes.drain(0..3 + size).skip(3).collect();
            if self.is_finished {
                let decrypted = self.decrypt(&raw)?;
                let node = decode_binary_node(&decrypted)?;
                frames.push(NoiseFrame::Node(node));
            } else {
                frames.push(NoiseFrame::Raw(raw));
            }
        }
        Ok(frames)
    }
}
