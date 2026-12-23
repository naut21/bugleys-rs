use crate::wa_binary::{
    are_jids_same_user, get_binary_node_children, is_hosted_lid_user, is_jid_broadcast,
    is_jid_group, is_jid_newsletter, is_jid_status_broadcast, is_lid_user, jid_normalized_user,
    BinaryNode, BinaryNodeContent,
};

pub mod nack_reasons {
    pub const SENDER_REACHOUT_TIMELOCKED: u16 = 463;
    pub const PARSING_ERROR: u16 = 487;
    pub const UNRECOGNIZED_STANZA: u16 = 488;
    pub const UNRECOGNIZED_STANZA_CLASS: u16 = 489;
    pub const UNRECOGNIZED_STANZA_TYPE: u16 = 490;
    pub const INVALID_PROTOBUF: u16 = 491;
    pub const INVALID_HOSTED_COMPANION_STANZA: u16 = 493;
    pub const MISSING_MESSAGE_SECRET: u16 = 495;
    pub const SIGNAL_ERROR_OLD_COUNTER: u16 = 496;
    pub const MESSAGE_DELETED_ON_PEER: u16 = 499;
    pub const UNHANDLED_ERROR: u16 = 500;
    pub const UNSUPPORTED_ADMIN_REVOKE: u16 = 550;
    pub const UNSUPPORTED_LID_GROUP: u16 = 551;
    pub const DB_OPERATION_FAILED: u16 = 552;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressingContext {
    pub addressing_mode: String,
    pub sender_alt: Option<String>,
    pub recipient_alt: Option<String>,
}

/// Mirrors `extractAddressingContext` from `lib/Utils/decode-wa-message.js`.
pub fn extract_addressing_context(stanza: &BinaryNode) -> AddressingContext {
    let sender = stanza.attr("participant").or_else(|| stanza.attr("from"));
    let recipient = stanza.attr("recipient");
    let addressing_mode = stanza
        .attr("addressing_mode")
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            if sender.is_some_and(|s| s.ends_with("lid")) {
                "lid".to_string()
            } else {
                "pn".to_string()
            }
        });
    let recipient_is_lid = match recipient {
        Some(r) => is_lid_user(r) || is_hosted_lid_user(r),
        None => addressing_mode == "lid",
    };

    let sender_alt = if addressing_mode == "lid" {
        stanza
            .attr("participant_pn")
            .or_else(|| stanza.attr("sender_pn"))
            .or_else(|| {
                if recipient.is_none() {
                    stanza.attr("peer_recipient_pn")
                } else {
                    None
                }
            })
    } else {
        stanza
            .attr("participant_lid")
            .or_else(|| stanza.attr("sender_lid"))
            .or_else(|| {
                if recipient.is_none() {
                    stanza.attr("peer_recipient_lid")
                } else {
                    None
                }
            })
    }
    .map(ToString::to_string);

    let recipient_alt = if recipient_is_lid {
        stanza
            .attr("peer_recipient_pn")
            .or_else(|| stanza.attr("recipient_pn"))
    } else {
        stanza
            .attr("peer_recipient_lid")
            .or_else(|| stanza.attr("recipient_lid"))
    }
    .map(ToString::to_string);

    AddressingContext {
        addressing_mode,
        sender_alt,
        recipient_alt,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageEncType {
    PkMsg,
    Msg,
    SkMsg,
    Plaintext,
    Unknown(String),
}

#[derive(Debug, Clone)]
pub struct DecodedEncPayload {
    pub enc_type: MessageEncType,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct DecodedMessageEnvelope {
    pub id: String,
    pub chat_id: String,
    pub from_me: bool,
    pub author: String,
    pub sender: String,
    pub is_group: bool,
    pub is_broadcast: bool,
    pub is_newsletter: bool,
    pub addressing: AddressingContext,
    pub timestamp: u64,
    pub push_name: Option<String>,
    pub enc_payloads: Vec<DecodedEncPayload>,
}

/// Decodes an incoming `message` stanza envelope into structured metadata and `enc` payloads.
pub fn decode_message_envelope(
    stanza: &BinaryNode,
    me_id: &str,
    me_lid: Option<&str>,
) -> Option<DecodedMessageEnvelope> {
    if stanza.tag != "message" {
        return None;
    }
    let from = stanza.attr("from")?;
    let id = stanza.attr("id")?.to_string();
    let participant = stanza.attr("participant");
    let recipient = stanza.attr("recipient");
    let addressing = extract_addressing_context(stanza);

    let is_group = is_jid_group(from);
    let is_status = is_jid_status_broadcast(from);
    let is_broadcast = is_jid_broadcast(from) && !is_status;
    let is_newsletter = is_jid_newsletter(from);

    let is_me = |jid: &str| {
        are_jids_same_user(jid, me_id) || me_lid.is_some_and(|lid| are_jids_same_user(jid, lid))
    };

    let (chat_id, from_me, author) = if is_group || is_broadcast || is_status {
        let p = participant.unwrap_or(from);
        (from.to_string(), is_me(p), p.to_string())
    } else if is_newsletter {
        (from.to_string(), is_me(from), from.to_string())
    } else if let Some(rec) = recipient {
        (jid_normalized_user(rec), true, from.to_string())
    } else {
        (jid_normalized_user(from), is_me(from), from.to_string())
    };

    let timestamp = stanza
        .attr("t")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let push_name = stanza.attr("notify").map(ToString::to_string);

    let mut enc_payloads = Vec::new();
    for enc in get_binary_node_children(stanza, "enc") {
        let enc_type = match enc.attr("type") {
            Some("pkmsg") => MessageEncType::PkMsg,
            Some("msg") => MessageEncType::Msg,
            Some("skmsg") => MessageEncType::SkMsg,
            Some(other) => MessageEncType::Unknown(other.to_string()),
            None => MessageEncType::Unknown(String::new()),
        };
        if let Some(BinaryNodeContent::Bytes(b)) = &enc.content {
            enc_payloads.push(DecodedEncPayload {
                enc_type,
                payload: b.clone(),
            });
        }
    }
    if enc_payloads.is_empty() {
        for pt in get_binary_node_children(stanza, "plaintext") {
            if let Some(BinaryNodeContent::Bytes(b)) = &pt.content {
                enc_payloads.push(DecodedEncPayload {
                    enc_type: MessageEncType::Plaintext,
                    payload: b.clone(),
                });
            }
        }
    }

    Some(DecodedMessageEnvelope {
        id,
        chat_id,
        from_me,
        author,
        sender: participant.unwrap_or(from).to_string(),
        is_group,
        is_broadcast,
        is_newsletter,
        addressing,
        timestamp,
        push_name,
        enc_payloads,
    })
}
