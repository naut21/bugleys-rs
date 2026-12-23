use crate::error::{BugleysError, Result};
use crate::wa_binary::{BinaryNode, S_WHATSAPP_NET};

pub fn build_community_link_group_iq(
    tag: &str,
    community_jid: &str,
    group_jid: &str,
) -> BinaryNode {
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("type", "set")
        .with_attr("to", community_jid)
        .with_attr("xmlns", "w:g2")
        .with_children(vec![BinaryNode::new("links").with_children(vec![
            BinaryNode::new("link")
                .with_attr("link_type", "sub_group")
                .with_children(vec![BinaryNode::new("group").with_attr("jid", group_jid)]),
        ])])
}

pub fn build_newsletter_follow_query(newsletter_jid: &str) -> serde_json::Value {
    serde_json::json!({ "newsletter_id": newsletter_jid })
}

pub fn build_business_catalog_iq(
    tag: &str,
    jid: &str,
    limit: u32,
    width: u32,
    height: u32,
) -> BinaryNode {
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("to", S_WHATSAPP_NET)
        .with_attr("type", "get")
        .with_attr("xmlns", "w:biz:catalog")
        .with_children(vec![BinaryNode::new("product_catalog")
            .with_attr("jid", jid)
            .with_attr("allow_shop_source", "true")
            .with_children(vec![
                BinaryNode::new("limit").with_text(limit.to_string()),
                BinaryNode::new("width").with_text(width.to_string()),
                BinaryNode::new("height").with_text(height.to_string()),
            ])])
}

pub fn build_report_message_iq(
    tag: &str,
    msg_id: &str,
    from_jid: &str,
    reason: &str,
) -> Result<BinaryNode> {
    if msg_id.is_empty() || from_jid.is_empty() {
        return Err(BugleysError::InvalidArgument(
            "report requires non-empty msg_id and from_jid".to_string(),
        ));
    }
    Ok(BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("to", S_WHATSAPP_NET)
        .with_attr("type", "set")
        .with_attr("xmlns", "spam")
        .with_children(vec![BinaryNode::new("spam_list")
            .with_attr("spam_flow", reason)
            .with_children(vec![BinaryNode::new("message")
                .with_attr("id", msg_id)
                .with_attr("from", from_jid)])]))
}
