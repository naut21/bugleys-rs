use crate::error::{BugleysError, Result};
use crate::types::{DisconnectReason, WAMessageKey, WAMessageStatus};
use crate::utils::crypto::{random_bytes, sha256};
use crate::wa_binary::{
    get_all_binary_node_children, get_binary_node_child, jid_decode, BinaryNode,
};
use rand::Rng;
use std::time::{SystemTime, UNIX_EPOCH};

const CROCKFORD_CHARACTERS: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTVWXYZ";
const STREAM_ERROR_LOGOUT_CODE: u16 = 516;

pub fn get_key_author<'a>(key: &'a WAMessageKey, me_id: &'a str) -> &'a str {
    if key.from_me.unwrap_or(false) {
        return me_id;
    }
    key.participant_alt
        .as_deref()
        .or(key.remote_jid_alt.as_deref())
        .or(key.participant.as_deref())
        .or(key.remote_jid.as_deref())
        .unwrap_or("")
}

pub fn is_string_null_or_empty(value: Option<&str>) -> bool {
    matches!(value, None | Some(""))
}

/// Applies random PKCS#7-like padding of 1..=16 bytes to a message buffer.
pub fn write_random_pad_max_16(msg: &[u8]) -> Vec<u8> {
    let pad = random_bytes(1);
    let pad_len = usize::from((pad[0] & 0x0f) + 1);
    let mut out = Vec::with_capacity(msg.len() + pad_len);
    out.extend_from_slice(msg);
    out.resize(msg.len() + pad_len, pad_len as u8);
    out
}

/// Removes PKCS#7-like padding of 1..=16 bytes.
pub fn unpad_random_max_16(data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Err(BugleysError::Crypto(
            "unpadPkcs7 given empty bytes".to_string(),
        ));
    }
    let pad_len = usize::from(data[data.len() - 1]);
    if pad_len == 0 || pad_len > data.len() {
        return Err(BugleysError::Crypto(format!(
            "unpad given {} bytes, but pad is {pad_len}",
            data.len()
        )));
    }
    Ok(data[..data.len() - pad_len].to_vec())
}

pub fn generate_participant_hash_v2(mut participants: Vec<String>) -> String {
    participants.sort();
    let digest = sha256(participants.join("").as_bytes());
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, digest);
    format!("2:{}", &b64[..6.min(b64.len())])
}

/// WA Web picks registration IDs from `1..=16380` and never uses `0`.
pub fn generate_registration_id() -> u32 {
    rand::thread_rng().gen_range(1..=16380)
}

pub fn encode_big_endian(mut value: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for i in (0..len).rev() {
        out[i] = (value & 0xff) as u8;
        value >>= 8;
    }
    out
}

pub fn unix_timestamp_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn generate_message_id_v2(user_id: Option<&str>) -> String {
    let mut data = vec![0u8; 8 + 20 + 16];
    let ts = unix_timestamp_seconds();
    data[..8].copy_from_slice(&ts.to_be_bytes());
    if let Some(uid) = user_id {
        if let Some(decoded) = jid_decode(uid) {
            if !decoded.user.is_empty() {
                let ubytes = decoded.user.as_bytes();
                let ulen = ubytes.len().min(15);
                data[8..8 + ulen].copy_from_slice(&ubytes[..ulen]);
                let suffix = b"@c.us";
                data[8 + ulen..8 + ulen + suffix.len()].copy_from_slice(suffix);
            }
        }
    }
    let rand_tail = random_bytes(16);
    data[28..44].copy_from_slice(&rand_tail);
    let hash = sha256(&data);
    let hex_str = hex::encode_upper(hash);
    format!("3EB0{}", &hex_str[..18])
}

pub fn generate_message_id() -> String {
    format!("3EB0{}", hex::encode_upper(random_bytes(18)))
}

pub fn generate_md_tag_prefix() -> String {
    let bytes = random_bytes(4);
    let a = u16::from_be_bytes([bytes[0], bytes[1]]);
    let b = u16::from_be_bytes([bytes[2], bytes[3]]);
    format!("{a}.{b}-")
}

pub fn get_status_from_receipt_type(receipt_type: Option<&str>) -> Option<WAMessageStatus> {
    match receipt_type {
        None => Some(WAMessageStatus::DeliveryAck),
        Some("sender") => Some(WAMessageStatus::ServerAck),
        Some("played") => Some(WAMessageStatus::Played),
        Some("read") | Some("read-self") => Some(WAMessageStatus::Read),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamErrorInfo {
    pub reason: String,
    pub status_code: u16,
}

/// Maps a `<stream:error>` node to a Baileys `DisconnectReason`, following WhatsApp Web.
pub fn get_error_code_from_stream_error(node: &BinaryNode) -> StreamErrorInfo {
    let conflict = get_binary_node_child(node, "conflict");
    let first_child = get_all_binary_node_children(node).first();
    let reason_node = conflict.or(first_child);
    let mut reason = reason_node
        .map(|n| n.tag.clone())
        .unwrap_or_else(|| "unknown".to_string());

    let status_code = if let Some(c) = conflict {
        if c.attr("type") == Some("replaced") {
            DisconnectReason::ConnectionReplaced.code()
        } else {
            DisconnectReason::LoggedOut.code()
        }
    } else if let Some(code_str) = node.attr("code") {
        let code = code_str
            .parse::<u16>()
            .unwrap_or(DisconnectReason::ConnectionLost.code());
        if code == STREAM_ERROR_LOGOUT_CODE {
            DisconnectReason::LoggedOut.code()
        } else {
            code
        }
    } else {
        DisconnectReason::ConnectionLost.code()
    };

    if status_code == DisconnectReason::RestartRequired.code() {
        reason = "restart required".to_string();
    }

    StreamErrorInfo {
        reason,
        status_code,
    }
}

pub fn get_call_status_from_node(node: &BinaryNode) -> &'static str {
    match node.tag.as_str() {
        "offer" | "offer_notice" => "offer",
        "terminate" => {
            if node.attr("reason") == Some("timeout") {
                "timeout"
            } else {
                "terminate"
            }
        }
        "preaccept" => "preaccept",
        "transport" => "transport",
        "relaylatency" => "relaylatency",
        "reject" => "reject",
        "accept" => "accept",
        _ => "ringing",
    }
}

pub fn is_wa_business_platform(platform: &str) -> bool {
    matches!(platform, "smbi" | "smba")
}

pub fn bytes_to_crockford(buffer: &[u8]) -> String {
    let mut value: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut out = String::new();
    for &b in buffer {
        value = (value << 8) | u32::from(b);
        bit_count += 8;
        while bit_count >= 5 {
            let idx = ((value >> (bit_count - 5)) & 31) as usize;
            out.push(CROCKFORD_CHARACTERS[idx] as char);
            bit_count -= 5;
        }
    }
    if bit_count > 0 {
        let idx = ((value << (5 - bit_count)) & 31) as usize;
        out.push(CROCKFORD_CHARACTERS[idx] as char);
    }
    out
}

pub fn get_code_from_ws_error(message: &str) -> u16 {
    const PREFIX: &str = "Unexpected server response: ";
    if let Some(rest) = message.strip_prefix(PREFIX) {
        if let Ok(code) = rest.trim().parse::<u16>() {
            if code >= 400 {
                return code;
            }
        }
    }
    if message.contains("timed out") {
        return 408;
    }
    500
}
