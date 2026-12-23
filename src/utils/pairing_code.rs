use crate::error::{BugleysError, Result};
use crate::types::AuthenticationCreds;
use crate::utils::browser_utils::get_pairing_code_platform;
use crate::utils::crypto::{
    aes_decrypt_ctr, aes_encrypt_ctr, aes_encrypt_gcm, derive_pairing_code_key, hkdf, random_bytes,
    Curve,
};
use crate::wa_binary::{get_binary_node_child, get_binary_node_child_buffer, BinaryNode, S_WHATSAPP_NET};
use base64::{engine::general_purpose::STANDARD, Engine};

/// Default 8-character pairing code matching `bugleys_orig/lib/Socket/socket.js`.
pub const DEFAULT_PAIRING_CODE: &str = "BUGLEYSS";

/// Encrypts the companion ephemeral public key with a PBKDF2-derived key from `pairing_code`.
/// Output layout: `salt(32) || iv(16) || aes256_ctr(ephemeral_pub, key, iv)`.
pub fn generate_pairing_key(pairing_code: &str, ephemeral_pub: &[u8]) -> Result<Vec<u8>> {
    let salt = random_bytes(32);
    let iv = random_bytes(16);
    let key = derive_pairing_code_key(pairing_code, &salt);
    let ciphered = aes_encrypt_ctr(ephemeral_pub, &key, &iv)?;
    let mut out = Vec::with_capacity(32 + 16 + ciphered.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ciphered);
    Ok(out)
}

/// Decrypts the primary device's wrapped ephemeral public key (`salt(32) || iv(16) || ct(32)`).
pub fn decipher_link_public_key(wrapped: &[u8], pairing_code: &str) -> Result<Vec<u8>> {
    if wrapped.len() < 80 {
        return Err(BugleysError::boom(
            400,
            format!("wrapped primary ephemeral key too short: {}", wrapped.len()),
        ));
    }
    let salt = &wrapped[0..32];
    let iv = &wrapped[32..48];
    let payload = &wrapped[48..80];
    let secret_key = derive_pairing_code_key(pairing_code, salt);
    aes_decrypt_ctr(payload, &secret_key, iv)
}

/// Builds the `companion_hello` IQ stanza sent by `requestPairingCode`.
pub fn build_companion_hello_iq(
    tag: &str,
    jid: &str,
    pairing_code: &str,
    creds: &AuthenticationCreds,
    browser: &[String; 3],
) -> Result<BinaryNode> {
    let platform = get_pairing_code_platform(browser);
    let wrapped_pub = generate_pairing_key(pairing_code, &creds.pairing_ephemeral_key_pair.public)?;

    Ok(BinaryNode::new("iq")
        .with_attr("to", S_WHATSAPP_NET)
        .with_attr("type", "set")
        .with_attr("id", tag)
        .with_attr("xmlns", "md")
        .with_children(vec![BinaryNode::new("link_code_companion_reg")
            .with_attr("jid", jid)
            .with_attr("stage", "companion_hello")
            .with_attr("should_show_push_notification", "true")
            .with_children(vec![
                BinaryNode::new("link_code_pairing_wrapped_companion_ephemeral_pub")
                    .with_bytes(wrapped_pub),
                BinaryNode::new("companion_server_auth_key_pub")
                    .with_bytes(creds.noise_key.public.clone()),
                BinaryNode::new("companion_platform_id").with_text(platform.id),
                BinaryNode::new("companion_platform_display").with_text(platform.display),
                BinaryNode::new("link_code_pairing_nonce").with_bytes(vec![0u8]),
            ])]))
}

pub struct CompanionFinishResult {
    pub adv_secret_key: String,
    pub iq: BinaryNode,
}

/// Processes a `link_code_companion_reg` (`stage="primary_hello"`) notification,
/// derives the shared `adv_secret_key`, and returns the `companion_finish` IQ stanza.
pub fn process_primary_hello_notification(
    node: &BinaryNode,
    tag: &str,
    creds: &AuthenticationCreds,
) -> Result<Option<CompanionFinishResult>> {
    let Some(reg) = get_binary_node_child(node, "link_code_companion_reg") else {
        return Ok(None);
    };
    if reg.attr("stage") != Some("primary_hello") {
        return Ok(None);
    }

    let pairing_code = creds
        .pairing_code
        .as_deref()
        .ok_or_else(|| BugleysError::boom(400, "missing pairing_code in creds"))?;
    let me_id = creds
        .me
        .as_ref()
        .map(|m| m.id.as_str())
        .ok_or_else(|| BugleysError::boom(400, "missing me.id in creds"))?;

    let pairing_ref = get_binary_node_child_buffer(reg, "link_code_pairing_ref")
        .ok_or_else(|| BugleysError::boom(400, "missing link_code_pairing_ref"))?;
    let primary_identity_pub = get_binary_node_child_buffer(reg, "primary_identity_pub")
        .ok_or_else(|| BugleysError::boom(400, "missing primary_identity_pub"))?;
    let wrapped_primary_ephemeral =
        get_binary_node_child_buffer(reg, "link_code_pairing_wrapped_primary_ephemeral_pub")
            .ok_or_else(|| {
                BugleysError::boom(400, "missing link_code_pairing_wrapped_primary_ephemeral_pub")
            })?;

    let code_pairing_pub = decipher_link_public_key(wrapped_primary_ephemeral, pairing_code)?;
    let companion_shared_key =
        Curve::shared_key(&creds.pairing_ephemeral_key_pair.private, &code_pairing_pub)?;

    let random = random_bytes(32);
    let link_code_salt = random_bytes(32);
    let link_code_pairing_expanded = hkdf(
        &companion_shared_key,
        32,
        &link_code_salt,
        b"link_code_pairing_key_bundle_encryption_key",
    )?;

    let mut encrypt_payload = Vec::with_capacity(
        creds.signed_identity_key.public.len() + primary_identity_pub.len() + random.len(),
    );
    encrypt_payload.extend_from_slice(&creds.signed_identity_key.public);
    encrypt_payload.extend_from_slice(primary_identity_pub);
    encrypt_payload.extend_from_slice(&random);

    let encrypt_iv = random_bytes(12);
    let encrypted = aes_encrypt_gcm(&encrypt_payload, &link_code_pairing_expanded, &encrypt_iv, &[])?;

    let mut wrapped_key_bundle =
        Vec::with_capacity(link_code_salt.len() + encrypt_iv.len() + encrypted.len());
    wrapped_key_bundle.extend_from_slice(&link_code_salt);
    wrapped_key_bundle.extend_from_slice(&encrypt_iv);
    wrapped_key_bundle.extend_from_slice(&encrypted);

    let identity_shared_key =
        Curve::shared_key(&creds.signed_identity_key.private, primary_identity_pub)?;
    let mut identity_payload =
        Vec::with_capacity(companion_shared_key.len() + identity_shared_key.len() + random.len());
    identity_payload.extend_from_slice(&companion_shared_key);
    identity_payload.extend_from_slice(&identity_shared_key);
    identity_payload.extend_from_slice(&random);

    let adv_secret_bytes = hkdf(&identity_payload, 32, &[], b"adv_secret")?;
    let adv_secret_key = STANDARD.encode(adv_secret_bytes);

    let iq = BinaryNode::new("iq")
        .with_attr("to", S_WHATSAPP_NET)
        .with_attr("type", "set")
        .with_attr("id", tag)
        .with_attr("xmlns", "md")
        .with_children(vec![BinaryNode::new("link_code_companion_reg")
            .with_attr("jid", me_id)
            .with_attr("stage", "companion_finish")
            .with_children(vec![
                BinaryNode::new("link_code_pairing_wrapped_key_bundle")
                    .with_bytes(wrapped_key_bundle),
                BinaryNode::new("companion_identity_public")
                    .with_bytes(creds.signed_identity_key.public.clone()),
                BinaryNode::new("link_code_pairing_ref").with_bytes(pairing_ref.to_vec()),
            ])]);

    Ok(Some(CompanionFinishResult { adv_secret_key, iq }))
}
