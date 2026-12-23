use crate::defaults::{MEDIA_HKDF_INFO_OVERRIDES, MEDIA_HKDF_KEY_MAPPING};
use crate::error::Result;
use crate::utils::crypto::{aes_decrypt_with_iv, aes_encrypt_with_iv, hkdf, hmac_sign, sha256};

pub fn hkdf_info_key(media_type: &str) -> String {
    if let Some(override_info) = MEDIA_HKDF_INFO_OVERRIDES.get(media_type) {
        return (*override_info).to_string();
    }
    let name = MEDIA_HKDF_KEY_MAPPING
        .get(media_type)
        .copied()
        .unwrap_or("");
    format!("WhatsApp {name} Keys")
}

#[derive(Debug, Clone)]
pub struct MediaKeys {
    pub iv: Vec<u8>,
    pub cipher_key: Vec<u8>,
    pub mac_key: Vec<u8>,
}

/// Expands a 32-byte media key into IV (16 bytes), cipherKey (32 bytes), and macKey (32 bytes).
pub fn get_media_keys(buffer: &[u8], media_type: &str) -> Result<MediaKeys> {
    let expanded = hkdf(
        buffer,
        112,
        &[0u8; 32],
        hkdf_info_key(media_type).as_bytes(),
    )?;
    Ok(MediaKeys {
        iv: expanded[..16].to_vec(),
        cipher_key: expanded[16..48].to_vec(),
        mac_key: expanded[48..80].to_vec(),
    })
}

#[derive(Debug, Clone)]
pub struct EncryptedMedia {
    pub media_enc: Vec<u8>,
    pub file_sha256: Vec<u8>,
    pub file_enc_sha256: Vec<u8>,
    pub file_length: usize,
    pub mac: Vec<u8>,
}

/// Encrypts raw media bytes using AES-256-CBC + truncated 10-byte HMAC-SHA256.
pub fn encrypt_media_payload(
    plaintext: &[u8],
    media_key: &[u8],
    media_type: &str,
) -> Result<EncryptedMedia> {
    let keys = get_media_keys(media_key, media_type)?;
    let enc = aes_encrypt_with_iv(plaintext, &keys.cipher_key, &keys.iv)?;
    let mut mac_input = Vec::with_capacity(keys.iv.len() + enc.len());
    mac_input.extend_from_slice(&keys.iv);
    mac_input.extend_from_slice(&enc);
    let mac = hmac_sign(&mac_input, &keys.mac_key)[..10].to_vec();

    let mut media_enc = Vec::with_capacity(enc.len() + mac.len());
    media_enc.extend_from_slice(&enc);
    media_enc.extend_from_slice(&mac);

    Ok(EncryptedMedia {
        file_sha256: sha256(plaintext),
        file_enc_sha256: sha256(&media_enc),
        file_length: plaintext.len(),
        media_enc,
        mac,
    })
}

/// Verifies the trailing 10-byte HMAC-SHA256 and decrypts a WhatsApp encrypted media buffer.
pub fn decrypt_media_payload(
    media_enc: &[u8],
    media_key: &[u8],
    media_type: &str,
) -> Result<Vec<u8>> {
    if media_enc.len() < 10 {
        return Err(crate::error::BugleysError::Crypto(
            "encrypted media payload shorter than 10-byte MAC".to_string(),
        ));
    }
    let keys = get_media_keys(media_key, media_type)?;
    let (enc, mac) = media_enc.split_at(media_enc.len() - 10);
    let mut mac_input = Vec::with_capacity(keys.iv.len() + enc.len());
    mac_input.extend_from_slice(&keys.iv);
    mac_input.extend_from_slice(enc);
    let expected = &hmac_sign(&mac_input, &keys.mac_key)[..10];
    if expected != mac {
        return Err(crate::error::BugleysError::Crypto(
            "media HMAC verification failed".to_string(),
        ));
    }
    aes_decrypt_with_iv(enc, &keys.cipher_key, &keys.iv)
}

pub fn get_url_from_direct_path(direct_path: &str) -> String {
    format!("https://mmg.whatsapp.net{direct_path}")
}
