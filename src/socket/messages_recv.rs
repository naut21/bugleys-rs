use crate::types::{AccountDetails, CallEvent, KeyPair, SignedKeyPair};
use crate::utils::generics::{encode_big_endian, get_call_status_from_node};
use crate::wa_binary::{get_all_binary_node_children, BinaryNode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingStanzaKind {
    Message,
    Receipt,
    Notification,
    Call,
    Ack,
    Ib,
    Iq,
    StreamError,
    Presence,
    ChatState,
    Unknown,
}

pub fn classify_incoming_node(node: &BinaryNode) -> IncomingStanzaKind {
    match node.tag.as_str() {
        "message" => IncomingStanzaKind::Message,
        "receipt" => IncomingStanzaKind::Receipt,
        "notification" => IncomingStanzaKind::Notification,
        "call" => IncomingStanzaKind::Call,
        "ack" => IncomingStanzaKind::Ack,
        "ib" => IncomingStanzaKind::Ib,
        "iq" => IncomingStanzaKind::Iq,
        "stream:error" => IncomingStanzaKind::StreamError,
        "presence" => IncomingStanzaKind::Presence,
        "chatstate" => IncomingStanzaKind::ChatState,
        _ => IncomingStanzaKind::Unknown,
    }
}

/// Builds a retry receipt stanza asking the sender to re-encrypt a failed message.
pub fn build_retry_receipt_node(
    msg_id: &str,
    to_jid: &str,
    participant: Option<&str>,
    retry_count: usize,
    timestamp: u64,
    registration_id: u32,
) -> BinaryNode {
    let mut node = BinaryNode::new("receipt")
        .with_attr("id", msg_id)
        .with_attr("to", to_jid)
        .with_attr("type", "retry");
    if let Some(p) = participant {
        node = node.with_attr("participant", p);
    }
    node.with_children(vec![
        BinaryNode::new("retry")
            .with_attr("count", retry_count.to_string())
            .with_attr("id", msg_id)
            .with_attr("t", timestamp.to_string())
            .with_attr("v", "1"),
        BinaryNode::new("registration").with_bytes(registration_id.to_be_bytes().to_vec()),
    ])
}

#[allow(clippy::too_many_arguments)]
pub fn build_retry_receipt_node_with_keys(
    msg_id: &str,
    to_jid: &str,
    participant: Option<&str>,
    recipient: Option<&str>,
    retry_count: usize,
    timestamp: u64,
    registration_id: u32,
    identity_public: &[u8],
    pre_key: (u32, &KeyPair),
    signed_pre_key: &SignedKeyPair,
    account: Option<&AccountDetails>,
) -> BinaryNode {
    let mut node = build_retry_receipt_node(
        msg_id,
        to_jid,
        participant,
        retry_count,
        timestamp,
        registration_id,
    );
    if let Some(recipient) = recipient {
        node = node.with_attr("recipient", recipient);
    }
    let mut keys_children = vec![
        BinaryNode::new("type").with_bytes(crate::defaults::KEY_BUNDLE_TYPE.to_vec()),
        BinaryNode::new("identity").with_bytes(identity_public.to_vec()),
        BinaryNode::new("key").with_children(vec![
            BinaryNode::new("id").with_bytes(encode_big_endian(u64::from(pre_key.0), 3)),
            BinaryNode::new("value").with_bytes(pre_key.1.public.clone()),
        ]),
        BinaryNode::new("skey").with_children(vec![
            BinaryNode::new("id")
                .with_bytes(encode_big_endian(u64::from(signed_pre_key.key_id), 3)),
            BinaryNode::new("value").with_bytes(signed_pre_key.key_pair.public.clone()),
            BinaryNode::new("signature").with_bytes(signed_pre_key.signature.clone()),
        ]),
    ];
    if let Some(identity_node) = crate::socket::messages_send::build_device_identity_node(account) {
        keys_children.push(identity_node);
    }
    let mut children = match node.content.take() {
        Some(crate::wa_binary::BinaryNodeContent::Nodes(nodes)) => nodes,
        _ => Vec::new(),
    };
    children.push(BinaryNode::new("keys").with_children(keys_children));
    node.with_children(children)
}

/// Extracts a [`CallEvent`] from an incoming `<call>` stanza node.
pub fn parse_call_event(node: &BinaryNode) -> Option<CallEvent> {
    if node.tag != "call" {
        return None;
    }
    let child = get_all_binary_node_children(node).first()?;
    let from = node.attr("from")?.to_string();
    let id = child
        .attr("call-id")
        .or_else(|| node.attr("id"))?
        .to_string();
    let date = node
        .attr("t")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let chat_id = child
        .attr("call-creator")
        .map(ToString::to_string)
        .unwrap_or_else(|| from.clone());
    let status = get_call_status_from_node(child).to_string();
    Some(CallEvent {
        chat_id,
        from,
        caller_pn: child.attr("caller_pn").map(ToString::to_string),
        id,
        date,
        offline: node.attr("offline").is_some(),
        status,
        is_video: child.attr("video").map(|_| true),
        is_group: child.attr("group-jid").map(|_| true),
    })
}
