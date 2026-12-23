use crate::wa_binary::BinaryNode;

/// Builds an ACK stanza for a received node, mirroring `buildAckStanza` in `lib/Utils/stanza-ack.js`.
pub fn build_ack_stanza(
    node: &BinaryNode,
    error_code: Option<u16>,
    me_id: Option<&str>,
) -> BinaryNode {
    let mut stanza = BinaryNode::new("ack").with_attr("class", node.tag.clone());
    if let Some(id) = node.attr("id") {
        stanza.attrs.insert("id".to_string(), id.to_string());
    }
    if let Some(from) = node.attr("from") {
        stanza.attrs.insert("to".to_string(), from.to_string());
    }
    if let Some(code) = error_code.filter(|c| *c != 0) {
        stanza.attrs.insert("error".to_string(), code.to_string());
    }
    if let Some(participant) = node.attr("participant") {
        stanza
            .attrs
            .insert("participant".to_string(), participant.to_string());
    }
    if let Some(recipient) = node.attr("recipient") {
        stanza
            .attrs
            .insert("recipient".to_string(), recipient.to_string());
    }
    if let Some(msg_type) = node.attr("type") {
        stanza
            .attrs
            .insert("type".to_string(), msg_type.to_string());
    }
    if node.tag == "message" {
        if let Some(me) = me_id.filter(|s| !s.is_empty()) {
            stanza.attrs.insert("from".to_string(), me.to_string());
        }
    }
    stanza
}
