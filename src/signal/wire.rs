//! Signal Protocol v3 wire-format codecs (`WhisperMessage`, `PreKeyWhisperMessage`,
//! `SenderKeyMessage`, `SenderKeyDistributionMessage`) and WhatsApp E2E session XML parsers.

use crate::defaults::KEY_BUNDLE_TYPE;
use crate::error::{BugleysError, Result};
use crate::signal::group::{SenderKeyDistributionMessage, SenderKeyMessage};
use crate::signal::ratchet::PreKeyBundle;
use crate::utils::crypto::{generate_signal_pub_key, hmac_sign, strip_signal_pub_key, Curve};
use crate::utils::proto_wire::{bytes_field, read_fields, varint_field, WireValue};
use crate::wa_binary::{
    assert_node_error_free, get_binary_node_child, get_binary_node_child_buffer,
    get_binary_node_child_uint, get_binary_node_children, BinaryNode,
};

/// Signal Protocol v3 version byte: `(3 << 4) | 3 = 0x33`.
pub const SIGNAL_VERSION_BYTE: u8 = 0x33;
pub const WHISPER_MAC_LEN: usize = 8;
pub const SENDER_KEY_SIG_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireWhisperMessage {
    pub ratchet_key: Vec<u8>,
    pub counter: u32,
    pub previous_counter: u32,
    pub ciphertext: Vec<u8>,
    pub mac: [u8; WHISPER_MAC_LEN],
    /// The version byte + protobuf body (everything covered by the MAC).
    pub mac_body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirePreKeyWhisperMessage {
    pub registration_id: u32,
    pub pre_key_id: Option<u32>,
    pub signed_pre_key_id: u32,
    pub base_key: Vec<u8>,
    pub identity_key: Vec<u8>,
    pub message: Vec<u8>,
}

/// Computes the 8-byte Signal v3 WhisperMessage MAC:
/// `HMAC-SHA256(mac_key, sender_identity_33 || receiver_identity_33 || version_and_proto)[..8]`.
pub fn compute_whisper_mac(
    mac_key: &[u8],
    sender_identity_key: &[u8],
    receiver_identity_key: &[u8],
    version_and_proto: &[u8],
) -> [u8; WHISPER_MAC_LEN] {
    let sender_33 = generate_signal_pub_key(sender_identity_key);
    let receiver_33 = generate_signal_pub_key(receiver_identity_key);
    let mut input =
        Vec::with_capacity(sender_33.len() + receiver_33.len() + version_and_proto.len());
    input.extend_from_slice(&sender_33);
    input.extend_from_slice(&receiver_33);
    input.extend_from_slice(version_and_proto);
    let digest = hmac_sign(&input, mac_key);
    let mut out = [0u8; WHISPER_MAC_LEN];
    out.copy_from_slice(&digest[..WHISPER_MAC_LEN]);
    out
}

/// Encodes a Signal v3 `WhisperMessage` (`[0x33] || proto || mac8`).
pub fn encode_whisper_message(
    ratchet_key: &[u8],
    counter: u32,
    previous_counter: u32,
    ciphertext: &[u8],
    mac_key: &[u8],
    sender_identity_key: &[u8],
    receiver_identity_key: &[u8],
) -> Vec<u8> {
    let ratchet_33 = generate_signal_pub_key(ratchet_key);
    let mut body = Vec::with_capacity(1 + 48 + ciphertext.len());
    body.push(SIGNAL_VERSION_BYTE);
    body.extend_from_slice(&bytes_field(1, &ratchet_33));
    body.extend_from_slice(&varint_field(2, u64::from(counter)));
    body.extend_from_slice(&varint_field(3, u64::from(previous_counter)));
    body.extend_from_slice(&bytes_field(4, ciphertext));

    let mac = compute_whisper_mac(mac_key, sender_identity_key, receiver_identity_key, &body);
    body.extend_from_slice(&mac);
    body
}

/// Decodes a Signal v3 `WhisperMessage` (`[0x33] || proto || mac8`).
pub fn decode_whisper_message(bytes: &[u8]) -> Result<WireWhisperMessage> {
    if bytes.len() < 1 + WHISPER_MAC_LEN {
        return Err(BugleysError::Signal("WhisperMessage too short".into()));
    }
    let version = bytes[0] >> 4;
    if version != 3 {
        return Err(BugleysError::Signal(format!(
            "unsupported WhisperMessage version {version}"
        )));
    }
    let body_end = bytes.len() - WHISPER_MAC_LEN;
    let proto_slice = &bytes[1..body_end];
    let mut mac = [0u8; WHISPER_MAC_LEN];
    mac.copy_from_slice(&bytes[body_end..]);

    let mut ratchet_key = None;
    let mut counter = 0u32;
    let mut previous_counter = 0u32;
    let mut ciphertext = None;
    for f in read_fields(proto_slice)? {
        match (f.field, f.value) {
            (1, WireValue::Bytes(b)) => ratchet_key = Some(b.to_vec()),
            (2, WireValue::Varint(v)) => counter = v as u32,
            (3, WireValue::Varint(v)) => previous_counter = v as u32,
            (4, WireValue::Bytes(b)) => ciphertext = Some(b.to_vec()),
            _ => {}
        }
    }
    Ok(WireWhisperMessage {
        ratchet_key: ratchet_key
            .ok_or_else(|| BugleysError::Signal("WhisperMessage missing ratchetKey".into()))?,
        counter,
        previous_counter,
        ciphertext: ciphertext
            .ok_or_else(|| BugleysError::Signal("WhisperMessage missing ciphertext".into()))?,
        mac,
        mac_body: bytes[..body_end].to_vec(),
    })
}

/// Encodes a Signal v3 `PreKeyWhisperMessage` (`[0x33] || proto`).
pub fn encode_pre_key_whisper_message(msg: &WirePreKeyWhisperMessage) -> Vec<u8> {
    let base_33 = generate_signal_pub_key(&msg.base_key);
    let ident_33 = generate_signal_pub_key(&msg.identity_key);
    let mut out = Vec::with_capacity(1 + 96 + msg.message.len());
    out.push(SIGNAL_VERSION_BYTE);
    if let Some(pk_id) = msg.pre_key_id {
        out.extend_from_slice(&varint_field(1, u64::from(pk_id)));
    }
    out.extend_from_slice(&bytes_field(2, &base_33));
    out.extend_from_slice(&bytes_field(3, &ident_33));
    out.extend_from_slice(&bytes_field(4, &msg.message));
    out.extend_from_slice(&varint_field(5, u64::from(msg.registration_id)));
    out.extend_from_slice(&varint_field(6, u64::from(msg.signed_pre_key_id)));
    out
}

/// Decodes a Signal v3 `PreKeyWhisperMessage` (`[0x33] || proto`).
pub fn decode_pre_key_whisper_message(bytes: &[u8]) -> Result<WirePreKeyWhisperMessage> {
    if bytes.is_empty() {
        return Err(BugleysError::Signal("PreKeyWhisperMessage empty".into()));
    }
    let version = bytes[0] >> 4;
    if version != 3 {
        return Err(BugleysError::Signal(format!(
            "unsupported PreKeyWhisperMessage version {version}"
        )));
    }
    let mut pre_key_id = None;
    let mut base_key = None;
    let mut identity_key = None;
    let mut message = None;
    let mut registration_id = 0u32;
    let mut signed_pre_key_id = 0u32;

    for f in read_fields(&bytes[1..])? {
        match (f.field, f.value) {
            (1, WireValue::Varint(v)) => pre_key_id = Some(v as u32),
            (2, WireValue::Bytes(b)) => base_key = Some(b.to_vec()),
            (3, WireValue::Bytes(b)) => identity_key = Some(b.to_vec()),
            (4, WireValue::Bytes(b)) => message = Some(b.to_vec()),
            (5, WireValue::Varint(v)) => registration_id = v as u32,
            (6, WireValue::Varint(v)) => signed_pre_key_id = v as u32,
            _ => {}
        }
    }

    Ok(WirePreKeyWhisperMessage {
        registration_id,
        pre_key_id,
        signed_pre_key_id,
        base_key: base_key
            .ok_or_else(|| BugleysError::Signal("PreKeyWhisperMessage missing baseKey".into()))?,
        identity_key: identity_key.ok_or_else(|| {
            BugleysError::Signal("PreKeyWhisperMessage missing identityKey".into())
        })?,
        message: message
            .ok_or_else(|| BugleysError::Signal("PreKeyWhisperMessage missing message".into()))?,
    })
}

/// Encodes a Signal v3 `SenderKeyDistributionMessage` (`[0x33] || proto`).
pub fn encode_sender_key_distribution_wire(dist: &SenderKeyDistributionMessage) -> Vec<u8> {
    let sig_pub_33 = generate_signal_pub_key(&dist.signature_key);
    let mut out = Vec::with_capacity(1 + 80);
    out.push(SIGNAL_VERSION_BYTE);
    out.extend_from_slice(&varint_field(1, u64::from(dist.id)));
    out.extend_from_slice(&varint_field(2, u64::from(dist.iteration)));
    out.extend_from_slice(&bytes_field(3, &dist.chain_key));
    out.extend_from_slice(&bytes_field(4, &sig_pub_33));
    out
}

/// Decodes a Signal v3 `SenderKeyDistributionMessage` (`[0x33] || proto`).
pub fn decode_sender_key_distribution_wire(bytes: &[u8]) -> Result<SenderKeyDistributionMessage> {
    if bytes.is_empty() {
        return Err(BugleysError::Signal(
            "SenderKeyDistributionMessage empty".into(),
        ));
    }
    let version = bytes[0] >> 4;
    if version != 3 {
        return Err(BugleysError::Signal(format!(
            "unsupported SenderKeyDistributionMessage version {version}"
        )));
    }
    let mut id = 0u32;
    let mut iteration = 0u32;
    let mut chain_key = None;
    let mut signature_key = None;
    for f in read_fields(&bytes[1..])? {
        match (f.field, f.value) {
            (1, WireValue::Varint(v)) => id = v as u32,
            (2, WireValue::Varint(v)) => iteration = v as u32,
            (3, WireValue::Bytes(b)) => chain_key = Some(b.to_vec()),
            (4, WireValue::Bytes(b)) => signature_key = Some(strip_signal_pub_key(b)?.to_vec()),
            _ => {}
        }
    }
    Ok(SenderKeyDistributionMessage {
        id,
        iteration,
        chain_key: chain_key
            .ok_or_else(|| BugleysError::Signal("SKDM missing chainKey".into()))?,
        signature_key: signature_key
            .ok_or_else(|| BugleysError::Signal("SKDM missing signingKey".into()))?,
    })
}

/// Encodes and XEdDSA-signs a Signal v3 `SenderKeyMessage` (`[0x33] || proto || sig64`).
pub fn encode_sender_key_message_wire(
    id: u32,
    iteration: u32,
    ciphertext: &[u8],
    signing_key_private: &[u8],
) -> Result<Vec<u8>> {
    let mut body = Vec::with_capacity(1 + 16 + ciphertext.len() + SENDER_KEY_SIG_LEN);
    body.push(SIGNAL_VERSION_BYTE);
    body.extend_from_slice(&varint_field(1, u64::from(id)));
    body.extend_from_slice(&varint_field(2, u64::from(iteration)));
    body.extend_from_slice(&bytes_field(3, ciphertext));
    let sig = Curve::sign(signing_key_private, &body)?;
    body.extend_from_slice(&sig);
    Ok(body)
}

/// Decodes and verifies the XEdDSA signature of a Signal v3 `SenderKeyMessage` (`[0x33] || proto || sig64`).
pub fn decode_sender_key_message_wire(
    bytes: &[u8],
    signing_key_public: &[u8],
) -> Result<SenderKeyMessage> {
    if bytes.len() < 1 + SENDER_KEY_SIG_LEN {
        return Err(BugleysError::Signal("SenderKeyMessage too short".into()));
    }
    let version = bytes[0] >> 4;
    if version != 3 {
        return Err(BugleysError::Signal(format!(
            "unsupported SenderKeyMessage version {version}"
        )));
    }
    let body_end = bytes.len() - SENDER_KEY_SIG_LEN;
    let body = &bytes[..body_end];
    let signature = &bytes[body_end..];

    if !Curve::verify(signing_key_public, body, signature) {
        return Err(BugleysError::Signal(
            "invalid SenderKeyMessage XEdDSA signature".into(),
        ));
    }

    let mut id = 0u32;
    let mut iteration = 0u32;
    let mut ciphertext = None;
    for f in read_fields(&bytes[1..body_end])? {
        match (f.field, f.value) {
            (1, WireValue::Varint(v)) => id = v as u32,
            (2, WireValue::Varint(v)) => iteration = v as u32,
            (3, WireValue::Bytes(b)) => ciphertext = Some(b.to_vec()),
            _ => {}
        }
    }
    Ok(SenderKeyMessage {
        id,
        iteration,
        ciphertext: ciphertext
            .ok_or_else(|| BugleysError::Signal("SenderKeyMessage missing ciphertext".into()))?,
        signature: signature.to_vec(),
    })
}

/// Extracts a [`PreKeyBundle`] from a `<user>` node inside a `fetch_prekeys` (`encrypt`) IQ reply,
/// or from a `<receipt type="retry">` stanza carrying `<keys>` and `<registration>`.
pub fn extract_pre_key_bundle_from_node(node: &BinaryNode) -> Result<Option<PreKeyBundle>> {
    let keys_node = get_binary_node_child(node, "keys").unwrap_or(node);
    if let Some(type_buf) = get_binary_node_child_buffer(keys_node, "type") {
        if type_buf.len() != 1 || type_buf[0] != KEY_BUNDLE_TYPE[0] {
            return Ok(None);
        }
    }
    let Some(identity_raw) = get_binary_node_child_buffer(keys_node, "identity") else {
        return Ok(None);
    };
    let Some(skey) = get_binary_node_child(keys_node, "skey") else {
        return Ok(None);
    };
    let Some(reg_id) = get_binary_node_child_uint(node, "registration", 4)
        .or_else(|| get_binary_node_child_uint(keys_node, "registration", 4))
    else {
        return Ok(None);
    };

    let Some(signed_pub) = get_binary_node_child_buffer(skey, "value") else {
        return Ok(None);
    };
    let Some(signed_sig) = get_binary_node_child_buffer(skey, "signature") else {
        return Ok(None);
    };
    let Some(signed_key_id) = get_binary_node_child_uint(skey, "id", 3) else {
        return Ok(None);
    };

    let (pre_key_id, pre_key) = if let Some(pk) = get_binary_node_child(keys_node, "key") {
        match (
            get_binary_node_child_uint(pk, "id", 3),
            get_binary_node_child_buffer(pk, "value"),
        ) {
            (Some(id), Some(val)) => (Some(id as u32), Some(strip_signal_pub_key(val)?.to_vec())),
            _ => (None, None),
        }
    } else {
        (None, None)
    };

    Ok(Some(PreKeyBundle {
        registration_id: reg_id as u32,
        identity_key: strip_signal_pub_key(identity_raw)?.to_vec(),
        signed_pre_key_id: signed_key_id as u32,
        signed_pre_key: strip_signal_pub_key(signed_pub)?.to_vec(),
        signed_pre_key_signature: signed_sig.to_vec(),
        pre_key_id,
        pre_key,
    }))
}

/// Parses all `<user>` bundles in an `encrypt` IQ reply (`<list><user jid="...">...`).
/// Mirrors `parseAndInjectE2ESessions` in `lib/Utils/signal.js`.
pub fn parse_e2e_session_bundles(node: &BinaryNode) -> Result<Vec<(String, PreKeyBundle)>> {
    let mut out = Vec::new();
    let Some(list) = get_binary_node_child(node, "list") else {
        return Ok(out);
    };
    for user in get_binary_node_children(list, "user") {
        if assert_node_error_free(user).is_err() {
            continue;
        }
        let Some(jid) = user.attr("jid") else {
            continue;
        };
        if let Some(bundle) = extract_pre_key_bundle_from_node(user)? {
            out.push((jid.to_string(), bundle));
        }
    }
    Ok(out)
}
