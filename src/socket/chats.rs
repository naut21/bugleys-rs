use crate::types::WAPresence;
use crate::wa_binary::{BinaryNode, S_WHATSAPP_NET};

pub fn build_presence_update_node(presence: WAPresence, to_jid: Option<&str>) -> BinaryNode {
    match presence {
        WAPresence::Available | WAPresence::Unavailable => {
            BinaryNode::new("presence").with_attr("type", presence.as_str())
        }
        WAPresence::Composing | WAPresence::Recording | WAPresence::Paused => {
            let mut inner = BinaryNode::new(if presence == WAPresence::Paused {
                "paused"
            } else {
                "composing"
            });
            if presence == WAPresence::Recording {
                inner = inner.with_attr("media", "audio");
            }
            let mut node = BinaryNode::new("chatstate").with_children(vec![inner]);
            if let Some(to) = to_jid {
                node = node.with_attr("to", to);
            }
            node
        }
    }
}

pub fn build_presence_subscribe_node(to_jid: &str) -> BinaryNode {
    BinaryNode::new("presence")
        .with_attr("type", "subscribe")
        .with_attr("to", to_jid)
}

pub fn build_fetch_blocklist_iq(tag: &str) -> BinaryNode {
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("xmlns", "blocklist")
        .with_attr("type", "get")
        .with_attr("to", S_WHATSAPP_NET)
}

pub fn build_update_block_status_iq(tag: &str, jid: &str, block: bool) -> BinaryNode {
    let action = if block { "block" } else { "unblock" };
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("xmlns", "blocklist")
        .with_attr("type", "set")
        .with_attr("to", S_WHATSAPP_NET)
        .with_children(vec![BinaryNode::new("item")
            .with_attr("action", action)
            .with_attr("jid", jid)])
}

pub fn build_fetch_privacy_settings_iq(tag: &str) -> BinaryNode {
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("xmlns", "privacy")
        .with_attr("type", "get")
        .with_attr("to", S_WHATSAPP_NET)
        .with_children(vec![BinaryNode::new("privacy")])
}

pub fn build_profile_status_iq(tag: &str, status: &str) -> BinaryNode {
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("to", S_WHATSAPP_NET)
        .with_attr("type", "set")
        .with_attr("xmlns", "status")
        .with_children(vec![BinaryNode::new("status").with_text(status)])
}

pub fn parse_presence(node: &BinaryNode) -> Option<crate::types::BaileysEvent> {
    let id = node.attr("from")?;
    let participant = node.attr("participant").unwrap_or(id);
    let mut presence = serde_json::json!({});
    let kind = match node.tag.as_str() {
        "presence" => {
            for (attr, field) in [("last", "lastSeen"), ("count", "groupOnlineCount")] {
                if let Some(value) = node.attr(attr).and_then(|s| s.parse::<u64>().ok()) {
                    presence[field] = value.into()
                }
            }
            if node.attr("type") == Some("unavailable") {
                "unavailable"
            } else {
                "available"
            }
        }
        "chatstate" => {
            let first = crate::wa_binary::get_all_binary_node_children(node).first()?;
            if first.attr("media") == Some("audio") {
                "recording"
            } else if first.tag == "paused" {
                "available"
            } else {
                &first.tag
            }
        }
        _ => return None,
    };
    presence["lastKnownPresence"] = kind.into();
    Some(crate::types::BaileysEvent::PresenceUpdate {
        id: id.to_owned(),
        presences: std::collections::HashMap::from([(participant.to_owned(), presence)]),
    })
}

impl super::WASocket {
    async fn set_account_setting(&self, child: BinaryNode) -> crate::Result<()> {
        let iq = BinaryNode::new("iq")
            .with_attr("xmlns", child.tag.clone())
            .with_attr("to", S_WHATSAPP_NET)
            .with_attr("type", "set")
            .with_children(vec![child]);
        self.query(iq, None).await?;
        Ok(())
    }

    async fn privacy_query(&self, name: &str, value: &str) -> crate::Result<()> {
        let category = BinaryNode::new("category")
            .with_attr("name", name)
            .with_attr("value", value);
        self.set_account_setting(BinaryNode::new("privacy").with_children(vec![category]))
            .await
    }

    pub async fn update_default_disappearing_mode(&self, duration: u64) -> crate::Result<()> {
        self.set_account_setting(
            BinaryNode::new("disappearing_mode").with_attr("duration", duration.to_string()),
        )
        .await
    }
    pub async fn update_messages_privacy(&self, value: &str) -> crate::Result<()> {
        self.privacy_query("messages", value).await
    }
    pub async fn update_call_privacy(&self, value: &str) -> crate::Result<()> {
        self.privacy_query("calladd", value).await
    }
    pub async fn update_last_seen_privacy(&self, value: &str) -> crate::Result<()> {
        self.privacy_query("last", value).await
    }
    pub async fn update_online_privacy(&self, value: &str) -> crate::Result<()> {
        self.privacy_query("online", value).await
    }
    pub async fn update_profile_picture_privacy(&self, value: &str) -> crate::Result<()> {
        self.privacy_query("profile", value).await
    }
    pub async fn update_status_privacy(&self, value: &str) -> crate::Result<()> {
        self.privacy_query("status", value).await
    }
    pub async fn update_read_receipts_privacy(&self, value: &str) -> crate::Result<()> {
        self.privacy_query("readreceipts", value).await
    }
    pub async fn update_groups_add_privacy(&self, value: &str) -> crate::Result<()> {
        self.privacy_query("groupadd", value).await
    }
}
