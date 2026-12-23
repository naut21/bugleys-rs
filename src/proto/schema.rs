//! Reflection over the wire types emitted by protococktail. Enums are numeric.
use super::Message;
use crate::{BugleysError, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use flate2::read::ZlibDecoder;
use once_cell::sync::Lazy;
use prost_reflect::{prost::Message as _, DescriptorPool, DynamicMessage, MessageDescriptor};
use serde_json::Value;
use std::io::Read;

static POOL: Lazy<DescriptorPool> = Lazy::new(|| {
    let encoded = include_str!("../../assets/schema.b64").replace('\n', "");
    let compressed = STANDARD.decode(encoded).expect("embedded schema base64");
    let mut bytes = Vec::new();
    ZlibDecoder::new(&compressed[..])
        .read_to_end(&mut bytes)
        .expect("embedded schema zlib");
    DescriptorPool::decode(&bytes[..]).expect("embedded descriptor set")
});

pub fn descriptor(name: &str) -> Result<MessageDescriptor> {
    POOL.get_message_by_name(name)
        .ok_or_else(|| BugleysError::Proto(format!("Unknown message {name}")))
}

pub fn encode_json(name: &str, value: &Value) -> Result<Vec<u8>> {
    Ok(DynamicMessage::deserialize(descriptor(name)?, value)?.encode_to_vec())
}

pub fn decode_json(name: &str, bytes: &[u8]) -> Result<Value> {
    let msg = DynamicMessage::decode(descriptor(name)?, bytes)
        .map_err(|e| BugleysError::Proto(e.to_string()))?;
    Ok(serde_json::to_value(msg)?)
}

impl Message {
    pub fn from_proto_json(value: &Value) -> Result<Self> {
        Self::decode(&encode_json("proto.Message", value)?)
    }
    pub fn to_proto_json(&self) -> Result<Value> {
        decode_json("proto.Message", &self.encode())
    }
    pub(crate) fn extra_content(&self) -> Value {
        if self.wire_extensions.is_empty() {
            return Value::Null;
        }
        self.to_proto_json().unwrap_or_default()
    }
}

/// Traverse future-proof wrappers without dropping the original envelope.
pub(crate) fn content(mut value: &Value) -> &Value {
    for _ in 0..24 {
        let Some(object) = value.as_object() else {
            break;
        };
        let Some(inner) = object.iter().find_map(|(key, val)| {
            let field = descriptor("proto.Message").ok()?.get_field_by_name(key)?;
            match field.kind() {
                prost_reflect::Kind::Message(m)
                    if matches!(
                        m.full_name(),
                        "proto.Message.FutureProofMessage" | "proto.Message.DeviceSentMessage"
                    ) =>
                {
                    val.get("message")
                }
                _ => None,
            }
        }) else {
            break;
        };
        value = inner;
    }
    value
}

pub(crate) fn media_type(value: &Value) -> Option<&'static str> {
    let msg = content(value);
    if msg.get("locationMessage").is_some() {
        return Some(if msg["locationMessage"]["isLive"] == true {
            "livelocation"
        } else {
            "location"
        });
    }
    if msg.get("videoMessage").is_some() {
        return Some(if msg["videoMessage"]["gifPlayback"] == true {
            "gif"
        } else {
            "video"
        });
    }
    if msg.get("audioMessage").is_some() {
        return Some(if msg["audioMessage"]["ptt"] == true {
            "ptt"
        } else {
            "audio"
        });
    }
    [
        ("imageMessage", "image"),
        ("instantImageMessage", "instant_image"),
        ("instantVideoMessage", "instant_video"),
        ("stickerMessage", "sticker"),
        ("stickerPackMessage", "sticker_pack"),
        ("liveLocationMessage", "livelocation"),
        ("contactMessage", "vcard"),
        ("contactsArrayMessage", "contact_array"),
        ("documentMessage", "document"),
        ("ptvMessage", "ptv"),
        ("buttonsResponseMessage", "buttons_response"),
        ("listMessage", "list"),
        ("listResponseMessage", "list_response"),
        ("orderMessage", "order"),
        ("productMessage", "product"),
        ("groupInviteMessage", "url"),
        ("eventInviteMessage", "url"),
        ("interactiveResponseMessage", "native_flow_response"),
        ("messageHistoryBundle", "group_history"),
        ("musicMessage", "music"),
        ("albumMessage", "collection"),
    ]
    .into_iter()
    .find_map(|(name, kind)| msg.get(name).map(|_| kind))
}
