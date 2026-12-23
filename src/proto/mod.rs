//! Wire-compatible WhatsApp Web protobuf message definitions (`proto.Message`, `proto.WebMessageInfo`,
//! `proto.MessageKey`, media messages, reactions, protocol messages, and future-proof wrappers).

pub mod schema;
use crate::error::Result;
use crate::utils::proto_wire::{bytes_field, read_fields, string_field, varint_field, WireValue};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtoMessageKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_jid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_me: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participant: Option<String>,
}

impl ProtoMessageKey {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = &self.remote_jid {
            out.extend_from_slice(&string_field(1, v));
        }
        if let Some(v) = self.from_me {
            out.extend_from_slice(&varint_field(2, u64::from(v)));
        }
        if let Some(v) = &self.id {
            out.extend_from_slice(&string_field(3, v));
        }
        if let Some(v) = &self.participant {
            out.extend_from_slice(&string_field(4, v));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => {
                    out.remote_jid = Some(String::from_utf8_lossy(b).into_owned())
                }
                (2, WireValue::Varint(v)) => out.from_me = Some(v != 0),
                (3, WireValue::Bytes(b)) => out.id = Some(String::from_utf8_lossy(b).into_owned()),
                (4, WireValue::Bytes(b)) => {
                    out.participant = Some(String::from_utf8_lossy(b).into_owned())
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SenderKeyDistributionMessageProto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub axolotl_sender_key_distribution_message: Option<Vec<u8>>,
}

impl SenderKeyDistributionMessageProto {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = &self.group_id {
            out.extend_from_slice(&string_field(1, v));
        }
        if let Some(v) = &self.axolotl_sender_key_distribution_message {
            out.extend_from_slice(&bytes_field(2, v));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => {
                    out.group_id = Some(String::from_utf8_lossy(b).into_owned())
                }
                (2, WireValue::Bytes(b)) => {
                    out.axolotl_sender_key_distribution_message = Some(b.to_vec())
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stanza_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quoted_message: Option<Box<Message>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_jid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentioned_jid: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarding_score: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration: Option<u32>,
}

impl ContextInfo {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = &self.stanza_id {
            out.extend_from_slice(&string_field(1, v));
        }
        if let Some(v) = &self.participant {
            out.extend_from_slice(&string_field(2, v));
        }
        if let Some(q) = &self.quoted_message {
            out.extend_from_slice(&bytes_field(3, &q.encode()));
        }
        if let Some(v) = &self.remote_jid {
            out.extend_from_slice(&string_field(4, v));
        }
        for jid in &self.mentioned_jid {
            out.extend_from_slice(&string_field(15, jid));
        }
        if let Some(score) = self.forwarding_score {
            out.extend_from_slice(&varint_field(21, u64::from(score)));
        }
        if let Some(exp) = self.expiration {
            out.extend_from_slice(&varint_field(25, u64::from(exp)));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => {
                    out.stanza_id = Some(String::from_utf8_lossy(b).into_owned())
                }
                (2, WireValue::Bytes(b)) => {
                    out.participant = Some(String::from_utf8_lossy(b).into_owned())
                }
                (3, WireValue::Bytes(b)) => {
                    out.quoted_message = Some(Box::new(Message::decode(b)?))
                }
                (4, WireValue::Bytes(b)) => {
                    out.remote_jid = Some(String::from_utf8_lossy(b).into_owned())
                }
                (15, WireValue::Bytes(b)) => out
                    .mentioned_jid
                    .push(String::from_utf8_lossy(b).into_owned()),
                (21, WireValue::Varint(v)) => out.forwarding_score = Some(v as u32),
                (25, WireValue::Varint(v)) => out.expiration = Some(v as u32),
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtendedTextMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_info: Option<Box<ContextInfo>>,
}

impl ExtendedTextMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = &self.text {
            out.extend_from_slice(&string_field(1, v));
        }
        if let Some(v) = &self.matched_text {
            out.extend_from_slice(&string_field(2, v));
        }
        if let Some(v) = &self.description {
            out.extend_from_slice(&string_field(5, v));
        }
        if let Some(v) = &self.title {
            out.extend_from_slice(&string_field(6, v));
        }
        if let Some(ctx) = &self.context_info {
            out.extend_from_slice(&bytes_field(17, &ctx.encode()));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => {
                    out.text = Some(String::from_utf8_lossy(b).into_owned())
                }
                (2, WireValue::Bytes(b)) => {
                    out.matched_text = Some(String::from_utf8_lossy(b).into_owned())
                }
                (5, WireValue::Bytes(b)) => {
                    out.description = Some(String::from_utf8_lossy(b).into_owned())
                }
                (6, WireValue::Bytes(b)) => {
                    out.title = Some(String::from_utf8_lossy(b).into_owned())
                }
                (17, WireValue::Bytes(b)) => {
                    out.context_info = Some(Box::new(ContextInfo::decode(b)?))
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mimetype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_enc_sha256: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jpeg_thumbnail: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_info: Option<Box<ContextInfo>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_once: Option<bool>,
}

impl ImageMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = &self.url {
            out.extend_from_slice(&string_field(1, v));
        }
        if let Some(v) = &self.mimetype {
            out.extend_from_slice(&string_field(2, v));
        }
        if let Some(v) = &self.caption {
            out.extend_from_slice(&string_field(3, v));
        }
        if let Some(v) = &self.file_sha256 {
            out.extend_from_slice(&bytes_field(4, v));
        }
        if let Some(v) = self.file_length {
            out.extend_from_slice(&varint_field(5, v));
        }
        if let Some(v) = self.height {
            out.extend_from_slice(&varint_field(6, u64::from(v)));
        }
        if let Some(v) = self.width {
            out.extend_from_slice(&varint_field(7, u64::from(v)));
        }
        if let Some(v) = &self.media_key {
            out.extend_from_slice(&bytes_field(8, v));
        }
        if let Some(v) = &self.file_enc_sha256 {
            out.extend_from_slice(&bytes_field(9, v));
        }
        if let Some(v) = &self.direct_path {
            out.extend_from_slice(&string_field(11, v));
        }
        if let Some(v) = &self.jpeg_thumbnail {
            out.extend_from_slice(&bytes_field(16, v));
        }
        if let Some(ctx) = &self.context_info {
            out.extend_from_slice(&bytes_field(17, &ctx.encode()));
        }
        if let Some(v) = self.view_once {
            out.extend_from_slice(&varint_field(25, u64::from(v)));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => out.url = Some(String::from_utf8_lossy(b).into_owned()),
                (2, WireValue::Bytes(b)) => {
                    out.mimetype = Some(String::from_utf8_lossy(b).into_owned())
                }
                (3, WireValue::Bytes(b)) => {
                    out.caption = Some(String::from_utf8_lossy(b).into_owned())
                }
                (4, WireValue::Bytes(b)) => out.file_sha256 = Some(b.to_vec()),
                (5, WireValue::Varint(v)) => out.file_length = Some(v),
                (6, WireValue::Varint(v)) => out.height = Some(v as u32),
                (7, WireValue::Varint(v)) => out.width = Some(v as u32),
                (8, WireValue::Bytes(b)) => out.media_key = Some(b.to_vec()),
                (9, WireValue::Bytes(b)) => out.file_enc_sha256 = Some(b.to_vec()),
                (11, WireValue::Bytes(b)) => {
                    out.direct_path = Some(String::from_utf8_lossy(b).into_owned())
                }
                (16, WireValue::Bytes(b)) => out.jpeg_thumbnail = Some(b.to_vec()),
                (17, WireValue::Bytes(b)) => {
                    out.context_info = Some(Box::new(ContextInfo::decode(b)?))
                }
                (25, WireValue::Varint(v)) => out.view_once = Some(v != 0),
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mimetype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_enc_sha256: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
}

impl DocumentMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = &self.url {
            out.extend_from_slice(&string_field(1, v));
        }
        if let Some(v) = &self.mimetype {
            out.extend_from_slice(&string_field(2, v));
        }
        if let Some(v) = &self.title {
            out.extend_from_slice(&string_field(3, v));
        }
        if let Some(v) = &self.file_sha256 {
            out.extend_from_slice(&bytes_field(4, v));
        }
        if let Some(v) = self.file_length {
            out.extend_from_slice(&varint_field(5, v));
        }
        if let Some(v) = &self.media_key {
            out.extend_from_slice(&bytes_field(7, v));
        }
        if let Some(v) = &self.file_name {
            out.extend_from_slice(&string_field(8, v));
        }
        if let Some(v) = &self.file_enc_sha256 {
            out.extend_from_slice(&bytes_field(9, v));
        }
        if let Some(v) = &self.direct_path {
            out.extend_from_slice(&string_field(10, v));
        }
        if let Some(v) = &self.caption {
            out.extend_from_slice(&string_field(20, v));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => out.url = Some(String::from_utf8_lossy(b).into_owned()),
                (2, WireValue::Bytes(b)) => {
                    out.mimetype = Some(String::from_utf8_lossy(b).into_owned())
                }
                (3, WireValue::Bytes(b)) => {
                    out.title = Some(String::from_utf8_lossy(b).into_owned())
                }
                (4, WireValue::Bytes(b)) => out.file_sha256 = Some(b.to_vec()),
                (5, WireValue::Varint(v)) => out.file_length = Some(v),
                (7, WireValue::Bytes(b)) => out.media_key = Some(b.to_vec()),
                (8, WireValue::Bytes(b)) => {
                    out.file_name = Some(String::from_utf8_lossy(b).into_owned())
                }
                (9, WireValue::Bytes(b)) => out.file_enc_sha256 = Some(b.to_vec()),
                (10, WireValue::Bytes(b)) => {
                    out.direct_path = Some(String::from_utf8_lossy(b).into_owned())
                }
                (20, WireValue::Bytes(b)) => {
                    out.caption = Some(String::from_utf8_lossy(b).into_owned())
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudioMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mimetype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ptt: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_enc_sha256: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_once: Option<bool>,
}

impl AudioMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = &self.url {
            out.extend_from_slice(&string_field(1, v));
        }
        if let Some(v) = &self.mimetype {
            out.extend_from_slice(&string_field(2, v));
        }
        if let Some(v) = &self.file_sha256 {
            out.extend_from_slice(&bytes_field(3, v));
        }
        if let Some(v) = self.file_length {
            out.extend_from_slice(&varint_field(4, v));
        }
        if let Some(v) = self.seconds {
            out.extend_from_slice(&varint_field(5, u64::from(v)));
        }
        if let Some(v) = self.ptt {
            out.extend_from_slice(&varint_field(6, u64::from(v)));
        }
        if let Some(v) = &self.media_key {
            out.extend_from_slice(&bytes_field(7, v));
        }
        if let Some(v) = &self.file_enc_sha256 {
            out.extend_from_slice(&bytes_field(8, v));
        }
        if let Some(v) = &self.direct_path {
            out.extend_from_slice(&string_field(9, v));
        }
        if let Some(v) = self.view_once {
            out.extend_from_slice(&varint_field(21, u64::from(v)));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => out.url = Some(String::from_utf8_lossy(b).into_owned()),
                (2, WireValue::Bytes(b)) => {
                    out.mimetype = Some(String::from_utf8_lossy(b).into_owned())
                }
                (3, WireValue::Bytes(b)) => out.file_sha256 = Some(b.to_vec()),
                (4, WireValue::Varint(v)) => out.file_length = Some(v),
                (5, WireValue::Varint(v)) => out.seconds = Some(v as u32),
                (6, WireValue::Varint(v)) => out.ptt = Some(v != 0),
                (7, WireValue::Bytes(b)) => out.media_key = Some(b.to_vec()),
                (8, WireValue::Bytes(b)) => out.file_enc_sha256 = Some(b.to_vec()),
                (9, WireValue::Bytes(b)) => {
                    out.direct_path = Some(String::from_utf8_lossy(b).into_owned())
                }
                (21, WireValue::Varint(v)) => out.view_once = Some(v != 0),
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VideoMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mimetype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gif_playback: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_enc_sha256: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_once: Option<bool>,
}

impl VideoMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = &self.url {
            out.extend_from_slice(&string_field(1, v));
        }
        if let Some(v) = &self.mimetype {
            out.extend_from_slice(&string_field(2, v));
        }
        if let Some(v) = &self.file_sha256 {
            out.extend_from_slice(&bytes_field(3, v));
        }
        if let Some(v) = self.file_length {
            out.extend_from_slice(&varint_field(4, v));
        }
        if let Some(v) = self.seconds {
            out.extend_from_slice(&varint_field(5, u64::from(v)));
        }
        if let Some(v) = &self.media_key {
            out.extend_from_slice(&bytes_field(6, v));
        }
        if let Some(v) = &self.caption {
            out.extend_from_slice(&string_field(7, v));
        }
        if let Some(v) = self.gif_playback {
            out.extend_from_slice(&varint_field(8, u64::from(v)));
        }
        if let Some(v) = &self.file_enc_sha256 {
            out.extend_from_slice(&bytes_field(11, v));
        }
        if let Some(v) = &self.direct_path {
            out.extend_from_slice(&string_field(13, v));
        }
        if let Some(v) = self.view_once {
            out.extend_from_slice(&varint_field(21, u64::from(v)));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => out.url = Some(String::from_utf8_lossy(b).into_owned()),
                (2, WireValue::Bytes(b)) => {
                    out.mimetype = Some(String::from_utf8_lossy(b).into_owned())
                }
                (3, WireValue::Bytes(b)) => out.file_sha256 = Some(b.to_vec()),
                (4, WireValue::Varint(v)) => out.file_length = Some(v),
                (5, WireValue::Varint(v)) => out.seconds = Some(v as u32),
                (6, WireValue::Bytes(b)) => out.media_key = Some(b.to_vec()),
                (7, WireValue::Bytes(b)) => {
                    out.caption = Some(String::from_utf8_lossy(b).into_owned())
                }
                (8, WireValue::Varint(v)) => out.gif_playback = Some(v != 0),
                (11, WireValue::Bytes(b)) => out.file_enc_sha256 = Some(b.to_vec()),
                (13, WireValue::Bytes(b)) => {
                    out.direct_path = Some(String::from_utf8_lossy(b).into_owned())
                }
                (21, WireValue::Varint(v)) => out.view_once = Some(v != 0),
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReactionMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<ProtoMessageKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_timestamp_ms: Option<u64>,
}

impl ReactionMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(k) = &self.key {
            out.extend_from_slice(&bytes_field(1, &k.encode()));
        }
        if let Some(t) = &self.text {
            out.extend_from_slice(&string_field(2, t));
        }
        if let Some(ts) = self.sender_timestamp_ms {
            out.extend_from_slice(&varint_field(4, ts));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => out.key = Some(ProtoMessageKey::decode(b)?),
                (2, WireValue::Bytes(b)) => {
                    out.text = Some(String::from_utf8_lossy(b).into_owned())
                }
                (4, WireValue::Varint(v)) => out.sender_timestamp_ms = Some(v),
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<ProtoMessageKey>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub msg_type: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_expiration: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_message: Option<Box<Message>>,
}

impl ProtocolMessage {
    pub const REVOKE: u32 = 0;
    pub const EPHEMERAL_SETTING: u32 = 3;
    pub const MESSAGE_EDIT: u32 = 14;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(k) = &self.key {
            out.extend_from_slice(&bytes_field(1, &k.encode()));
        }
        if let Some(t) = self.msg_type {
            out.extend_from_slice(&varint_field(2, u64::from(t)));
        }
        if let Some(exp) = self.ephemeral_expiration {
            out.extend_from_slice(&varint_field(4, u64::from(exp)));
        }
        if let Some(ed) = &self.edited_message {
            out.extend_from_slice(&bytes_field(14, &ed.encode()));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => out.key = Some(ProtoMessageKey::decode(b)?),
                (2, WireValue::Varint(v)) => out.msg_type = Some(v as u32),
                (4, WireValue::Varint(v)) => out.ephemeral_expiration = Some(v as u32),
                (14, WireValue::Bytes(b)) => {
                    out.edited_message = Some(Box::new(Message::decode(b)?))
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSentMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_jid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Box<Message>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phash: Option<String>,
}

impl DeviceSentMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(d) = &self.destination_jid {
            out.extend_from_slice(&string_field(1, d));
        }
        if let Some(m) = &self.message {
            out.extend_from_slice(&bytes_field(2, &m.encode()));
        }
        if let Some(p) = &self.phash {
            out.extend_from_slice(&string_field(3, p));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => {
                    out.destination_jid = Some(String::from_utf8_lossy(b).into_owned())
                }
                (2, WireValue::Bytes(b)) => out.message = Some(Box::new(Message::decode(b)?)),
                (3, WireValue::Bytes(b)) => {
                    out.phash = Some(String::from_utf8_lossy(b).into_owned())
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageContextInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_list_metadata_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_secret: Option<Vec<u8>>,
}

impl MessageContextInfo {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = self.device_list_metadata_version {
            out.extend_from_slice(&varint_field(2, u64::from(v)));
        }
        if let Some(s) = &self.message_secret {
            out.extend_from_slice(&bytes_field(3, s));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (2, WireValue::Varint(v)) => out.device_list_metadata_version = Some(v as u32),
                (3, WireValue::Bytes(b)) => out.message_secret = Some(b.to_vec()),
                _ => {}
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FutureProofMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Box<Message>>,
}

impl FutureProofMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(m) = &self.message {
            out.extend_from_slice(&bytes_field(1, &m.encode()));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            if let (1, WireValue::Bytes(b)) = (f.field, f.value) {
                out.message = Some(Box::new(Message::decode(b)?));
            }
        }
        Ok(out)
    }
}

/// Core WhatsApp `proto.Message` wire codec.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    /// Original fields not fully represented by the convenience structs.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub wire_extensions: std::collections::BTreeMap<u32, (Vec<u8>, Vec<u8>)>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_key_distribution_message: Option<SenderKeyDistributionMessageProto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_message: Option<ImageMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_text_message: Option<ExtendedTextMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_message: Option<DocumentMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_message: Option<AudioMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_message: Option<VideoMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_message: Option<ProtocolMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_sent_message: Option<DeviceSentMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_context_info: Option<MessageContextInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_once_message: Option<FutureProofMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_message: Option<FutureProofMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reaction_message: Option<ReactionMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_once_message_v2: Option<FutureProofMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_message: Option<FutureProofMessage>,
}

impl Message {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            conversation: Some(text.into()),
            ..Default::default()
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let typed = self.encode_typed();
        if self.wire_extensions.is_empty() {
            return typed;
        }
        let mut fields = split_fields(&typed).expect("typed message encoding");
        for (&tag, (projection, original)) in &self.wire_extensions {
            if fields.get(&tag).map(Vec::as_slice).unwrap_or_default() == projection {
                fields.insert(tag, original.clone());
            }
        }
        fields.into_values().flatten().collect()
    }

    fn encode_typed(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(v) = &self.conversation {
            out.extend_from_slice(&string_field(1, v));
        }
        if let Some(v) = &self.sender_key_distribution_message {
            out.extend_from_slice(&bytes_field(2, &v.encode()));
        }
        if let Some(v) = &self.image_message {
            out.extend_from_slice(&bytes_field(3, &v.encode()));
        }
        if let Some(v) = &self.extended_text_message {
            out.extend_from_slice(&bytes_field(6, &v.encode()));
        }
        if let Some(v) = &self.document_message {
            out.extend_from_slice(&bytes_field(7, &v.encode()));
        }
        if let Some(v) = &self.audio_message {
            out.extend_from_slice(&bytes_field(8, &v.encode()));
        }
        if let Some(v) = &self.video_message {
            out.extend_from_slice(&bytes_field(9, &v.encode()));
        }
        if let Some(v) = &self.protocol_message {
            out.extend_from_slice(&bytes_field(12, &v.encode()));
        }
        if let Some(v) = &self.device_sent_message {
            out.extend_from_slice(&bytes_field(31, &v.encode()));
        }
        if let Some(v) = &self.message_context_info {
            out.extend_from_slice(&bytes_field(35, &v.encode()));
        }
        if let Some(v) = &self.view_once_message {
            out.extend_from_slice(&bytes_field(37, &v.encode()));
        }
        if let Some(v) = &self.ephemeral_message {
            out.extend_from_slice(&bytes_field(40, &v.encode()));
        }
        if let Some(v) = &self.reaction_message {
            out.extend_from_slice(&bytes_field(46, &v.encode()));
        }
        if let Some(v) = &self.view_once_message_v2 {
            out.extend_from_slice(&bytes_field(55, &v.encode()));
        }
        if let Some(v) = &self.edited_message {
            out.extend_from_slice(&bytes_field(58, &v.encode()));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        thread_local! {static DEPTH: std::cell::Cell<u8> = const {std::cell::Cell::new(0)};}
        DEPTH.with(|depth| {
            let previous = depth.get();
            if previous >= 24 {
                return Err(crate::BugleysError::Proto("Message nesting limit".into()));
            }
            depth.set(previous + 1);
            let result = Self::decode_inner(bytes);
            depth.set(previous);
            result
        })
    }

    fn decode_inner(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => {
                    out.conversation = Some(String::from_utf8_lossy(b).into_owned())
                }
                (2, WireValue::Bytes(b)) => {
                    out.sender_key_distribution_message =
                        Some(SenderKeyDistributionMessageProto::decode(b)?)
                }
                (3, WireValue::Bytes(b)) => out.image_message = Some(ImageMessage::decode(b)?),
                (6, WireValue::Bytes(b)) => {
                    out.extended_text_message = Some(ExtendedTextMessage::decode(b)?)
                }
                (7, WireValue::Bytes(b)) => {
                    out.document_message = Some(DocumentMessage::decode(b)?)
                }
                (8, WireValue::Bytes(b)) => out.audio_message = Some(AudioMessage::decode(b)?),
                (9, WireValue::Bytes(b)) => out.video_message = Some(VideoMessage::decode(b)?),
                (12, WireValue::Bytes(b)) => {
                    out.protocol_message = Some(ProtocolMessage::decode(b)?)
                }
                (31, WireValue::Bytes(b)) => {
                    out.device_sent_message = Some(DeviceSentMessage::decode(b)?)
                }
                (35, WireValue::Bytes(b)) => {
                    out.message_context_info = Some(MessageContextInfo::decode(b)?)
                }
                (37, WireValue::Bytes(b)) => {
                    out.view_once_message = Some(FutureProofMessage::decode(b)?)
                }
                (40, WireValue::Bytes(b)) => {
                    out.ephemeral_message = Some(FutureProofMessage::decode(b)?)
                }
                (46, WireValue::Bytes(b)) => {
                    out.reaction_message = Some(ReactionMessage::decode(b)?)
                }
                (55, WireValue::Bytes(b)) => {
                    out.view_once_message_v2 = Some(FutureProofMessage::decode(b)?)
                }
                (58, WireValue::Bytes(b)) => {
                    out.edited_message = Some(FutureProofMessage::decode(b)?)
                }
                _ => {}
            }
        }
        let typed = out.encode_typed();
        if typed != bytes {
            let mut projection = split_fields(&typed)?;
            for (tag, raw) in split_fields(bytes)? {
                let partial = projection.remove(&tag).unwrap_or_default();
                if partial != raw {
                    out.wire_extensions.insert(tag, (partial, raw));
                }
            }
        }
        Ok(out)
    }

    /// Unwraps `ephemeralMessage`, `viewOnceMessage`, `viewOnceMessageV2`, `editedMessage`, and `deviceSentMessage`.
    /// Mirrors `normalizeMessageContent` and `getFutureProofMessage`.
    pub fn normalize(&self) -> &Message {
        let mut cur = self;
        for _ in 0..5 {
            if let Some(inner) = cur
                .ephemeral_message
                .as_ref()
                .or(cur.view_once_message.as_ref())
                .or(cur.view_once_message_v2.as_ref())
                .or(cur.edited_message.as_ref())
                .and_then(|fp| fp.message.as_deref())
            {
                cur = inner;
            } else if let Some(inner) = cur
                .device_sent_message
                .as_ref()
                .and_then(|d| d.message.as_deref())
            {
                cur = inner;
            } else {
                break;
            }
        }
        cur
    }

    /// Returns whether this message (or any wrapped inner message) is view-once content.
    /// Mirrors `isViewOnceContent` in `lib/Utils/future-proof-message.js`.
    pub fn is_view_once(&self) -> bool {
        if self.view_once_message.is_some() || self.view_once_message_v2.is_some() {
            return true;
        }
        if self
            .image_message
            .as_ref()
            .is_some_and(|m| m.view_once == Some(true))
            || self
                .video_message
                .as_ref()
                .is_some_and(|m| m.view_once == Some(true))
            || self
                .audio_message
                .as_ref()
                .is_some_and(|m| m.view_once == Some(true))
        {
            return true;
        }
        if let Some(inner) = self
            .ephemeral_message
            .as_ref()
            .or(self.edited_message.as_ref())
            .and_then(|fp| fp.message.as_deref())
            .or_else(|| {
                self.device_sent_message
                    .as_ref()
                    .and_then(|d| d.message.as_deref())
            })
        {
            return inner.is_view_once();
        }
        false
    }

    /// Returns the primary text content if this is a conversation or extended text message.
    pub fn extract_text(&self) -> Option<&str> {
        let norm = self.normalize();
        norm.conversation.as_deref().or_else(|| {
            norm.extended_text_message
                .as_ref()
                .and_then(|e| e.text.as_deref())
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebMessageInfo {
    pub key: ProtoMessageKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_timestamp: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_name: Option<String>,
}

impl WebMessageInfo {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&bytes_field(1, &self.key.encode()));
        if let Some(m) = &self.message {
            out.extend_from_slice(&bytes_field(2, &m.encode()));
        }
        if let Some(ts) = self.message_timestamp {
            out.extend_from_slice(&varint_field(3, ts));
        }
        if let Some(s) = self.status {
            out.extend_from_slice(&varint_field(4, u64::from(s)));
        }
        if let Some(p) = &self.participant {
            out.extend_from_slice(&string_field(5, p));
        }
        if let Some(pn) = &self.push_name {
            out.extend_from_slice(&string_field(19, pn));
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        for f in read_fields(bytes)? {
            match (f.field, f.value) {
                (1, WireValue::Bytes(b)) => out.key = ProtoMessageKey::decode(b)?,
                (2, WireValue::Bytes(b)) => out.message = Some(Message::decode(b)?),
                (3, WireValue::Varint(v)) => out.message_timestamp = Some(v),
                (4, WireValue::Varint(v)) => out.status = Some(v as u32),
                (5, WireValue::Bytes(b)) => {
                    out.participant = Some(String::from_utf8_lossy(b).into_owned())
                }
                (19, WireValue::Bytes(b)) => {
                    out.push_name = Some(String::from_utf8_lossy(b).into_owned())
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

// Group repeated fields without changing their order, including fixed-width values.
fn split_fields(bytes: &[u8]) -> Result<std::collections::BTreeMap<u32, Vec<u8>>> {
    use prost_reflect::prost::encoding::{decode_key, skip_field, DecodeContext};
    let mut input = bytes;
    let mut fields = std::collections::BTreeMap::<u32, Vec<u8>>::new();
    let error = |e: prost_reflect::prost::DecodeError| crate::BugleysError::Proto(e.to_string());
    while !input.is_empty() {
        let start = input;
        let (tag, wire) = decode_key(&mut input).map_err(error)?;
        skip_field(wire, tag, &mut input, DecodeContext::default()).map_err(error)?;
        fields
            .entry(tag)
            .or_default()
            .extend_from_slice(&start[..start.len() - input.len()]);
    }
    Ok(fields)
}
