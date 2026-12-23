use crate::utils::crypto::{hkdf, hmac_sign};
use crate::wa_binary::BinaryNode;

const REPORTING_TOKEN_INFO: &[u8] = b"Report Token";

/// Derives a 16-byte WhatsApp message reporting token for abuse reporting nodes.
pub fn derive_reporting_token(
    message_secret: &[u8],
    message_id: &str,
    sender_jid: &str,
    remote_jid: &str,
    encoded_message: &[u8],
) -> crate::error::Result<Vec<u8>> {
    let key_info = format!("{message_id}{sender_jid}{remote_jid}");
    let first = hkdf(message_secret, 32, &[0u8; 32], REPORTING_TOKEN_INFO)?;
    let token_key = hkdf(&first, 32, &[0u8; 32], key_info.as_bytes())?;
    let mac = hmac_sign(encoded_message, &token_key);
    Ok(mac[..16].to_vec())
}

pub fn build_reporting_node(reporting_token: &[u8], version: u8) -> BinaryNode {
    BinaryNode::new("reporting").with_children(vec![BinaryNode::new("reporting_token")
        .with_attr("v", version.to_string())
        .with_bytes(reporting_token.to_vec())])
}
