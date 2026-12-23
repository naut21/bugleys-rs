use crate::error::{BugleysError, Result};
use crate::utils::crypto::{aes_decrypt_gcm, aes_encrypt_gcm, hkdf, GCM_TAG_LENGTH};

pub const MESSAGE_SECRET_LENGTH: usize = 32;
pub const GCM_IV_LENGTH: usize = 12;
const BOT_MESSAGE_INFO: &[u8] = b"Bot Message";

fn uses_aad(use_case: &str) -> bool {
    matches!(use_case, "Poll Vote" | "Event Response")
}

fn addon_aad(use_case: &str, stanza_id: &str, addon_sender: &str) -> Vec<u8> {
    if uses_aad(use_case) {
        format!("{stanza_id}\0{addon_sender}").into_bytes()
    } else {
        Vec::new()
    }
}

fn assert_secret(secret: &[u8]) -> Result<()> {
    if secret.len() != MESSAGE_SECRET_LENGTH {
        return Err(BugleysError::Crypto(format!(
            "invalid messageSecret size: expected {MESSAGE_SECRET_LENGTH}, got {}",
            secret.len()
        )));
    }
    Ok(())
}

fn assert_envelope(iv: &[u8], payload: &[u8]) -> Result<()> {
    if iv.len() != GCM_IV_LENGTH {
        return Err(BugleysError::Crypto(format!(
            "invalid IV size: expected {GCM_IV_LENGTH}, got {}",
            iv.len()
        )));
    }
    if payload.len() < GCM_TAG_LENGTH {
        return Err(BugleysError::Crypto(format!(
            "encrypted payload too short: need at least {GCM_TAG_LENGTH} bytes, got {}",
            payload.len()
        )));
    }
    Ok(())
}

fn hkdf32(ikm: &[u8], info: &[u8]) -> Result<Vec<u8>> {
    hkdf(ikm, 32, &[0u8; 32], info)
}

#[derive(Debug, Clone)]
pub struct AddonCandidate {
    pub original_sender: String,
    pub addon_sender: String,
}

#[derive(Debug, Clone)]
pub struct BotMessageCandidate {
    pub msg_id: String,
    pub target_sender: String,
    pub bot_jid: String,
}

#[derive(Debug, Clone)]
pub struct DecryptedWithIndex {
    pub plaintext: Vec<u8>,
    pub index: usize,
}

pub fn derive_addon_key(
    message_secret: &[u8],
    stanza_id: &str,
    original_sender: &str,
    addon_sender: &str,
    use_case: &str,
) -> Result<Vec<u8>> {
    assert_secret(message_secret)?;
    let info = format!("{stanza_id}{original_sender}{addon_sender}{use_case}");
    hkdf32(message_secret, info.as_bytes())
}

pub fn encrypt_addon(
    plaintext: &[u8],
    message_secret: &[u8],
    iv: &[u8],
    stanza_id: &str,
    candidate: &AddonCandidate,
    use_case: &str,
) -> Result<Vec<u8>> {
    if iv.len() != GCM_IV_LENGTH {
        return Err(BugleysError::Crypto(format!(
            "invalid IV size: expected {GCM_IV_LENGTH}, got {}",
            iv.len()
        )));
    }
    let key = derive_addon_key(
        message_secret,
        stanza_id,
        &candidate.original_sender,
        &candidate.addon_sender,
        use_case,
    )?;
    let aad = addon_aad(use_case, stanza_id, &candidate.addon_sender);
    aes_encrypt_gcm(plaintext, &key, iv, &aad)
}

pub fn decrypt_addon(
    enc_payload: &[u8],
    iv: &[u8],
    message_secret: &[u8],
    stanza_id: &str,
    candidates: &[AddonCandidate],
    use_case: &str,
) -> Result<DecryptedWithIndex> {
    assert_envelope(iv, enc_payload)?;
    assert_secret(message_secret)?;
    if candidates.is_empty() {
        return Err(BugleysError::Crypto(
            "no JID candidates supplied".to_string(),
        ));
    }
    for (index, c) in candidates.iter().enumerate() {
        let key = derive_addon_key(
            message_secret,
            stanza_id,
            &c.original_sender,
            &c.addon_sender,
            use_case,
        )?;
        let aad = addon_aad(use_case, stanza_id, &c.addon_sender);
        if let Ok(plaintext) = aes_decrypt_gcm(enc_payload, &key, iv, &aad) {
            return Ok(DecryptedWithIndex { plaintext, index });
        }
    }
    Err(BugleysError::Crypto(
        "GCM tag verification failed".to_string(),
    ))
}

pub fn derive_bot_message_key(
    message_secret: &[u8],
    candidate: &BotMessageCandidate,
) -> Result<Vec<u8>> {
    assert_secret(message_secret)?;
    let first = hkdf32(message_secret, BOT_MESSAGE_INFO)?;
    let info = format!(
        "{}{}{}",
        candidate.msg_id, candidate.target_sender, candidate.bot_jid
    );
    hkdf32(&first, info.as_bytes())
}

pub fn encrypt_bot_message(
    plaintext: &[u8],
    message_secret: &[u8],
    iv: &[u8],
    candidate: &BotMessageCandidate,
) -> Result<Vec<u8>> {
    if iv.len() != GCM_IV_LENGTH {
        return Err(BugleysError::Crypto(format!(
            "invalid IV size: expected {GCM_IV_LENGTH}, got {}",
            iv.len()
        )));
    }
    let key = derive_bot_message_key(message_secret, candidate)?;
    let aad = format!("{}\0{}", candidate.msg_id, candidate.bot_jid);
    aes_encrypt_gcm(plaintext, &key, iv, aad.as_bytes())
}

pub fn decrypt_bot_message(
    enc_payload: &[u8],
    iv: &[u8],
    message_secret: &[u8],
    candidates: &[BotMessageCandidate],
) -> Result<DecryptedWithIndex> {
    assert_envelope(iv, enc_payload)?;
    assert_secret(message_secret)?;
    if candidates.is_empty() {
        return Err(BugleysError::Crypto(
            "no JID candidates supplied".to_string(),
        ));
    }
    for (index, c) in candidates.iter().enumerate() {
        let key = derive_bot_message_key(message_secret, c)?;
        let aad = format!("{}\0{}", c.msg_id, c.bot_jid);
        if let Ok(plaintext) = aes_decrypt_gcm(enc_payload, &key, iv, aad.as_bytes()) {
            return Ok(DecryptedWithIndex { plaintext, index });
        }
    }
    Err(BugleysError::Crypto(
        "GCM tag verification failed".to_string(),
    ))
}
