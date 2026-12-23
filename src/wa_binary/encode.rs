use crate::error::{BugleysError, Result};
use crate::wa_binary::constants::{tags, WAP_DICT};
use crate::wa_binary::jid_utils::{jid_decode, FullJid};
use crate::wa_binary::types::{BinaryNode, BinaryNodeContent};

fn is_ad_jid_server(server: &str) -> bool {
    matches!(server, "s.whatsapp.net" | "lid" | "hosted" | "hosted.lid")
}

fn is_canonical_ad_device(s: &str) -> bool {
    if s == "0" {
        return true;
    }
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 || bytes[0] == b'0' {
        return false;
    }
    bytes.iter().all(|b| b.is_ascii_digit())
}

/// Returns the decoded JID only if writing it as JID_PAIR / AD_JID and reading it back
/// yields the exact same string.
fn get_lossless_jid(s: &str) -> Option<FullJid> {
    let decoded = jid_decode(s)?;
    let sep_idx = s.find('@')?;
    if decoded.server.is_empty() || s[sep_idx + 1..].contains('@') {
        return None;
    }
    if decoded.device.is_none() {
        let reconstructed = format!("{}@{}", decoded.user, decoded.server);
        return if reconstructed == s {
            Some(decoded)
        } else {
            None
        };
    }
    if !is_ad_jid_server(&decoded.server) {
        return None;
    }
    let user_combined = &s[..sep_idx];
    let parts: Vec<&str> = user_combined.split(':').collect();
    if parts.len() != 2
        || parts[0].contains('_')
        || !is_canonical_ad_device(parts[1])
        || decoded.device.unwrap_or(0) > 255
    {
        return None;
    }
    Some(decoded)
}

fn is_nibble(s: &str) -> bool {
    if s.is_empty() || s.len() > tags::PACKED_MAX {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn is_hex(s: &str) -> bool {
    if s.is_empty() || s.len() > tags::PACKED_MAX {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

fn pack_nibble(b: u8) -> Result<u8> {
    match b {
        b'-' => Ok(10),
        b'.' => Ok(11),
        0 => Ok(15),
        b'0'..=b'9' => Ok(b - b'0'),
        _ => Err(BugleysError::Binary(format!(
            "invalid byte for nibble: {:?}",
            b as char
        ))),
    }
}

fn pack_hex(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'A'..=b'F' => Ok(10 + b - b'A'),
        b'a'..=b'f' => Ok(10 + b - b'a'),
        0 => Ok(15),
        _ => Err(BugleysError::Binary(format!(
            "invalid hex char: {:?}",
            b as char
        ))),
    }
}

fn push_byte_length(out: &mut Vec<u8>, length: usize) -> Result<()> {
    if length >= (1usize << 32) {
        return Err(BugleysError::Binary(format!(
            "string too large to encode: {length}"
        )));
    }
    if length >= (1 << 20) {
        out.push(tags::BINARY_32);
        out.extend_from_slice(&(length as u32).to_be_bytes());
    } else if length >= 256 {
        out.push(tags::BINARY_20);
        out.push(((length >> 16) & 0x0f) as u8);
        out.push(((length >> 8) & 0xff) as u8);
        out.push((length & 0xff) as u8);
    } else {
        out.push(tags::BINARY_8);
        out.push(length as u8);
    }
    Ok(())
}

fn write_string_raw(out: &mut Vec<u8>, s: &str) -> Result<()> {
    let bytes = s.as_bytes();
    push_byte_length(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_packed_bytes(out: &mut Vec<u8>, s: &str, is_nibble_mode: bool) -> Result<()> {
    if s.len() > tags::PACKED_MAX {
        return Err(BugleysError::Binary("too many bytes to pack".to_string()));
    }
    out.push(if is_nibble_mode {
        tags::NIBBLE_8
    } else {
        tags::HEX_8
    });
    let mut rounded_len = s.len().div_ceil(2);
    if !s.len().is_multiple_of(2) {
        rounded_len |= 128;
    }
    out.push(rounded_len as u8);
    let pack = if is_nibble_mode {
        pack_nibble
    } else {
        pack_hex
    };
    let bytes = s.as_bytes();
    let half = bytes.len() / 2;
    for i in 0..half {
        let v1 = pack(bytes[2 * i])?;
        let v2 = pack(bytes[2 * i + 1])?;
        out.push((v1 << 4) | v2);
    }
    if !bytes.len().is_multiple_of(2) {
        let v1 = pack(bytes[bytes.len() - 1])?;
        let v2 = pack(0)?;
        out.push((v1 << 4) | v2);
    }
    Ok(())
}

fn write_jid(out: &mut Vec<u8>, jid: &FullJid) -> Result<()> {
    if let Some(device) = jid.device {
        out.push(tags::AD_JID);
        out.push(jid.domain_type);
        out.push(device as u8);
        write_string(out, &jid.user)?;
    } else {
        out.push(tags::JID_PAIR);
        if !jid.user.is_empty() {
            write_string(out, &jid.user)?;
        } else {
            out.push(tags::LIST_EMPTY);
        }
        write_string(out, &jid.server)?;
    }
    Ok(())
}

fn write_string(out: &mut Vec<u8>, s: &str) -> Result<()> {
    if s.is_empty() {
        return write_string_raw(out, s);
    }
    if let Some(token) = WAP_DICT.token_map.get(s) {
        if let Some(dict) = token.dict {
            out.push(tags::DICTIONARY_0 + dict);
        }
        out.push(token.index);
        return Ok(());
    }
    if is_nibble(s) {
        return write_packed_bytes(out, s, true);
    }
    if is_hex(s) {
        return write_packed_bytes(out, s, false);
    }
    if let Some(decoded) = get_lossless_jid(s) {
        return write_jid(out, &decoded);
    }
    write_string_raw(out, s)
}

fn write_list_start(out: &mut Vec<u8>, list_size: usize) -> Result<()> {
    if list_size == 0 {
        out.push(tags::LIST_EMPTY);
    } else if list_size < 256 {
        out.push(tags::LIST_8);
        out.push(list_size as u8);
    } else if list_size <= u16::MAX as usize {
        out.push(tags::LIST_16);
        out.extend_from_slice(&(list_size as u16).to_be_bytes());
    } else {
        return Err(BugleysError::Binary(format!(
            "list too large to encode: {list_size}"
        )));
    }
    Ok(())
}

fn write_node(out: &mut Vec<u8>, node: &BinaryNode) -> Result<()> {
    if node.tag.is_empty() {
        return Err(BugleysError::Binary(
            "Invalid node: tag cannot be empty".to_string(),
        ));
    }
    let has_content = node.content.is_some();
    let list_size = 2 * node.attrs.len() + 1 + usize::from(has_content);
    write_list_start(out, list_size)?;
    write_string(out, &node.tag)?;
    for (k, v) in &node.attrs {
        write_string(out, k)?;
        write_string(out, v)?;
    }
    if let Some(content) = &node.content {
        match content {
            BinaryNodeContent::String(s) => write_string(out, s)?,
            BinaryNodeContent::Bytes(bytes) => {
                push_byte_length(out, bytes.len())?;
                out.extend_from_slice(bytes);
            }
            BinaryNodeContent::Nodes(children) => {
                write_list_start(out, children.len())?;
                for child in children {
                    write_node(out, child)?;
                }
            }
        }
    }
    Ok(())
}

/// Encodes a [`BinaryNode`] into WhatsApp binary format with a leading `0x00` uncompressed flag byte.
pub fn encode_binary_node(node: &BinaryNode) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(512);
    out.push(0);
    write_node(&mut out, node)?;
    Ok(out)
}

/// Encodes a [`BinaryNode`] without the leading flag byte.
pub fn encode_binary_node_into(node: &BinaryNode, buffer: &mut Vec<u8>) -> Result<()> {
    write_node(buffer, node)
}
