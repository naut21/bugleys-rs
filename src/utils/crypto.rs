use crate::defaults::KEY_BUNDLE_TYPE;
use crate::error::{BugleysError, Result};
use crate::types::{KeyPair, SignedKeyPair};
use crate::utils::xeddsa::{xeddsa_sign, xeddsa_verify};
use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use ctr::cipher::StreamCipher;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

pub const GCM_TAG_LENGTH: usize = 16;
pub const PAIRING_PBKDF2_ITERATIONS: u32 = 2 << 16; // 131,072

/// Prefix version byte (0x05) to a 32-byte public key, matching Signal conventions.
pub fn generate_signal_pub_key(pub_key: &[u8]) -> Vec<u8> {
    if pub_key.len() == 33 {
        pub_key.to_vec()
    } else {
        let mut out = Vec::with_capacity(KEY_BUNDLE_TYPE.len() + pub_key.len());
        out.extend_from_slice(KEY_BUNDLE_TYPE);
        out.extend_from_slice(pub_key);
        out
    }
}

/// Strip leading 0x05 version byte if present.
pub fn strip_signal_pub_key(pub_key: &[u8]) -> Result<[u8; 32]> {
    let raw = if pub_key.len() == 33 && pub_key[0] == KEY_BUNDLE_TYPE[0] {
        &pub_key[1..]
    } else if pub_key.len() == 32 {
        pub_key
    } else {
        return Err(BugleysError::Crypto(format!(
            "invalid public key length: {}",
            pub_key.len()
        )));
    };
    let mut arr = [0u8; 32];
    arr.copy_from_slice(raw);
    Ok(arr)
}

/// Curve25519 / X25519 + XEdDSA signature helper matching `Curve` in `lib/Utils/crypto.js`.
pub struct Curve;

impl Curve {
    pub fn generate_key_pair() -> KeyPair {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = X25519PublicKey::from(&secret);
        KeyPair {
            private: secret.to_bytes().to_vec(),
            public: public.as_bytes().to_vec(),
        }
    }

    pub fn shared_key(private_key: &[u8], public_key: &[u8]) -> Result<Vec<u8>> {
        if private_key.len() != 32 {
            return Err(BugleysError::Crypto(format!(
                "invalid private key length: {}",
                private_key.len()
            )));
        }
        let mut priv_arr = [0u8; 32];
        priv_arr.copy_from_slice(private_key);
        let pub_arr = strip_signal_pub_key(public_key)?;
        let secret = StaticSecret::from(priv_arr);
        let public = X25519PublicKey::from(pub_arr);
        let shared = secret.diffie_hellman(&public);
        if !shared.was_contributory() {
            return Err(BugleysError::Crypto("Invalid peer public key".into()));
        }
        Ok(shared.as_bytes().to_vec())
    }

    pub fn generate_signing_key_pair() -> KeyPair {
        Self::generate_key_pair()
    }

    pub fn sign(private_key: &[u8], buf: &[u8]) -> Result<Vec<u8>> {
        Ok(xeddsa_sign(private_key, buf)?.to_vec())
    }

    pub fn verify(pub_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        xeddsa_verify(pub_key, message, signature)
    }
}

pub fn signed_key_pair(identity_key_pair: &KeyPair, key_id: u32) -> Result<SignedKeyPair> {
    let pre_key = Curve::generate_key_pair();
    let pub_key = generate_signal_pub_key(&pre_key.public);
    let signature = Curve::sign(&identity_key_pair.private, &pub_key)?;
    Ok(SignedKeyPair {
        key_pair: pre_key,
        signature,
        key_id,
    })
}

/// Encrypt AES-256-GCM with the 16-byte authentication tag suffixed to ciphertext.
pub fn aes_encrypt_gcm(
    plaintext: &[u8],
    key: &[u8],
    iv: &[u8],
    additional_data: &[u8],
) -> Result<Vec<u8>> {
    if iv.len() != 12 {
        return Err(BugleysError::Crypto(format!(
            "invalid AES-GCM IV size: expected 12, got {}",
            iv.len()
        )));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| BugleysError::Crypto(format!("invalid AES-256-GCM key: {e}")))?;
    let nonce = Nonce::from_slice(iv);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: additional_data,
            },
        )
        .map_err(|e| BugleysError::Crypto(format!("AES-GCM encrypt failed: {e}")))
}

/// Decrypt AES-256-GCM where the 16-byte authentication tag is suffixed to ciphertext.
pub fn aes_decrypt_gcm(
    ciphertext: &[u8],
    key: &[u8],
    iv: &[u8],
    additional_data: &[u8],
) -> Result<Vec<u8>> {
    if iv.len() != 12 {
        return Err(BugleysError::Crypto(format!(
            "invalid AES-GCM IV size: expected 12, got {}",
            iv.len()
        )));
    }
    if ciphertext.len() < GCM_TAG_LENGTH {
        return Err(BugleysError::Crypto(format!(
            "Invalid AES-GCM ciphertext: expected at least {GCM_TAG_LENGTH} bytes, got {}",
            ciphertext.len()
        )));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| BugleysError::Crypto(format!("invalid AES-256-GCM key: {e}")))?;
    let nonce = Nonce::from_slice(iv);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: additional_data,
            },
        )
        .map_err(|_| BugleysError::Crypto("GCM tag verification failed".to_string()))
}

pub fn aes_encrypt_ctr(plaintext: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>> {
    let mut cipher = Aes256Ctr::new_from_slices(key, iv)
        .map_err(|e| BugleysError::Crypto(format!("AES-CTR init failed: {e}")))?;
    let mut buf = plaintext.to_vec();
    cipher.apply_keystream(&mut buf);
    Ok(buf)
}

pub fn aes_decrypt_ctr(ciphertext: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>> {
    aes_encrypt_ctr(ciphertext, key, iv)
}

/// Encrypt AES-256-CBC with a random 16-byte IV prefixed to the output.
pub fn aes_encrypt(plaintext: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);
    let ct = aes_encrypt_with_iv(plaintext, key, &iv)?;
    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt AES-256-CBC where the 16-byte IV is prefixed to the buffer.
pub fn aes_decrypt(buffer: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    if buffer.len() < 16 {
        return Err(BugleysError::Crypto(
            "AES-CBC buffer too short for IV".to_string(),
        ));
    }
    aes_decrypt_with_iv(&buffer[16..], key, &buffer[..16])
}

pub fn aes_encrypt_with_iv(plaintext: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256CbcEnc::new_from_slices(key, iv)
        .map_err(|e| BugleysError::Crypto(format!("AES-CBC encrypt init failed: {e}")))?;
    Ok(cipher.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
}

pub fn aes_decrypt_with_iv(ciphertext: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256CbcDec::new_from_slices(key, iv)
        .map_err(|e| BugleysError::Crypto(format!("AES-CBC decrypt init failed: {e}")))?;
    cipher
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|e| BugleysError::Crypto(format!("AES-CBC decrypt failed: {e}")))
}

pub fn hmac_sign(buffer: &[u8], key: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(buffer);
    mac.finalize().into_bytes().to_vec()
}

pub fn hmac_sign_sha512(buffer: &[u8], key: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(buffer);
    mac.finalize().into_bytes().to_vec()
}

pub fn sha256(buffer: &[u8]) -> Vec<u8> {
    Sha256::digest(buffer).to_vec()
}

pub fn md5(buffer: &[u8]) -> Vec<u8> {
    Md5::digest(buffer).to_vec()
}

pub fn hkdf(ikm: &[u8], expanded_length: usize, salt: &[u8], info: &[u8]) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = vec![0u8; expanded_length];
    hk.expand(info, &mut okm)
        .map_err(|e| BugleysError::Crypto(format!("HKDF expand failed: {e}")))?;
    Ok(okm)
}

pub fn derive_pairing_code_key(pairing_code: &str, salt: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(
        pairing_code.as_bytes(),
        salt,
        PAIRING_PBKDF2_ITERATIONS,
        &mut out,
    );
    out
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    OsRng.fill_bytes(&mut out);
    out
}
