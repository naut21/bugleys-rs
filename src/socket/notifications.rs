use crate::{
    wa_binary::{
        get_all_binary_node_children as all, get_binary_node_child as child,
        get_binary_node_child_string as text, get_binary_node_children as children,
        jid_normalized_user, BinaryNode,
    },
    BaileysEvent as Event,
};
use serde_json::json;

pub(super) fn events(
    node: &BinaryNode,
    repo: &crate::signal::SignalRepository,
    devices: &super::DeviceCache,
) -> Vec<Event> {
    let mut events = Vec::new();
    let from = node.attr("from").unwrap_or_default();
    match node.attr("type") {
        Some("picture") => {
            if let Some(change) = child(node, "set").or_else(|| child(node, "delete")) {
                let id = jid_normalized_user(change.attr("jid").unwrap_or(from));
                if !id.is_empty() {
                    events.push(Event::ContactsUpdate(vec![
                        json!({"id":id,"imgUrl":if change.tag=="set"{"changed"}else{"removed"}}),
                    ]));
                }
            }
        }
        Some("devices") => {
            devices.invalidate(&jid_normalized_user(from));
        }
        Some("account_sync") => {
            if let Some(list) = child(node, "blocklist") {
                for item in children(list, "item") {
                    let Some(jid) = item.attr("jid") else {
                        continue;
                    };
                    let kind = match item.attr("action") {
                        Some("block") => "add",
                        Some("unblock") => "remove",
                        _ => continue,
                    };
                    events.push(Event::BlocklistUpdate {
                        blocklist: vec![jid.to_owned()],
                        update_type: kind.into(),
                    });
                }
            }
        }
        Some("w:gp2" | "w:g2") if crate::wa_binary::is_jid_group(from) => {
            let author = node.attr("participant").map(str::to_owned);
            for change in all(node) {
                let mut update = json!({"id":from,"author":author});
                match change.tag.as_str() {
                    "create" => {
                        if let Some(meta) = super::extract_group_metadata(change) {
                            super::groups::learn_group_mappings(repo, &meta);
                            events.push(Event::GroupsUpsert(vec![meta]));
                        }
                        continue;
                    }
                    "add" | "remove" | "leave" | "promote" | "demote" | "modify" => {
                        let mut participants = Vec::new();
                        let mut pairs = Vec::new();
                        for member in children(change, "participant") {
                            let Some(jid) = member.attr("jid") else {
                                continue;
                            };
                            participants.push(jid.to_owned());
                            if let Some(other) =
                                member.attr("phone_number").or_else(|| member.attr("lid"))
                            {
                                pairs.push((jid.to_owned(), other.to_owned()));
                            }
                        }
                        repo.lid_mapping.store_lid_pn_mappings(&pairs);
                        if !participants.is_empty() {
                            events.push(Event::GroupParticipantsUpdate {
                                id: from.into(),
                                author: author.clone(),
                                participants,
                                action: if change.tag == "leave" {
                                    "remove".into()
                                } else {
                                    change.tag.clone()
                                },
                            });
                        }
                        continue;
                    }
                    "subject" => update["subject"] = json!(change.attr("subject")),
                    "description" => {
                        update["desc"] = json!(text(change, "body"));
                        update["descId"] = json!(change.attr("id"));
                    }
                    "locked" | "unlocked" => update["restrict"] = json!(change.tag == "locked"),
                    "announcement" | "not_announcement" => {
                        update["announce"] = json!(change.tag == "announcement")
                    }
                    "allow_admin_reports" | "not_allow_admin_reports" => {
                        update["allowAdminReports"] = json!(change.tag == "allow_admin_reports")
                    }
                    "ephemeral" | "not_ephemeral" => {
                        update["ephemeralDuration"] = json!(change
                            .attr("expiration")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0))
                    }
                    "member_add_mode" => {
                        update["memberAddMode"] = json!(
                            text(node, "member_add_mode").as_deref() == Some("all_member_add")
                        )
                    }
                    "membership_approval_mode" => {
                        update["joinApprovalMode"] = json!(
                            child(change, "group_join").and_then(|n| n.attr("state")) == Some("on")
                        )
                    }
                    _ => continue,
                }
                events.push(Event::GroupsUpdate(vec![update]));
            }
        }
        _ => {}
    }
    events
}

pub(super) fn receipts(node: &BinaryNode) -> Option<Event> {
    let from = node.attr("from")?;
    let first = node.attr("id")?;
    let status = crate::utils::generics::get_status_from_receipt_type(node.attr("type"));
    let mut seen = std::collections::HashSet::new();
    let additional = child(node, "list")
        .into_iter()
        .flat_map(|list| children(list, "item"))
        .filter_map(|item| item.attr("id"));
    let updates = std::iter::once(first)
        .chain(additional)
        .filter(|id| seen.insert(*id))
        .map(|id| {
            json!({
            "key":{"remoteJid":from,"id":id,"participant":node.attr("participant")},
            "receipt":{"type":node.attr("type"),"status":status,"t":node.attr("t")}
            })
        })
        .collect();
    Some(Event::MessageReceiptUpdate(updates))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnectionConfig, WASocket};
    #[tokio::test]
    async fn notification_and_batch_receipt() {
        let socket = WASocket::new(ConnectionConfig::default(), None);
        let mut rx = socket.subscribe();
        let notification = BinaryNode::new("notification")
            .with_attr("type", "w:gp2")
            .with_attr("from", "12@g.us")
            .with_attr("id", "a")
            .with_children(vec![
                BinaryNode::new("add").with_children(vec![BinaryNode::new("participant")
                    .with_attr("jid", "9@lid")
                    .with_attr("phone_number", "8@s.whatsapp.net")]),
                BinaryNode::new("subject").with_attr("subject", "Familia"),
            ]);
        assert_eq!(
            socket.handle_incoming_node_replies(notification).await[0].tag,
            "ack"
        );
        assert!(
            matches!(rx.try_recv(),Ok(Event::GroupParticipantsUpdate{action,..}) if action=="add")
        );
        assert!(matches!(rx.try_recv(),Ok(Event::GroupsUpdate(v)) if v[0]["subject"]=="Familia"));
        assert_eq!(
            socket
                .signal_repository
                .lid_mapping
                .get_pn_for_lid("9@lid")
                .as_deref(),
            Some("8@s.whatsapp.net")
        );
        let receipt = BinaryNode::new("receipt")
            .with_attr("from", "9@lid")
            .with_attr("id", "a")
            .with_attr("type", "read")
            .with_children(vec![BinaryNode::new("list").with_children(vec![
                BinaryNode::new("item").with_attr("id", "b"),
                BinaryNode::new("item").with_attr("id", "a"),
            ])]);
        socket.handle_incoming_node_replies(receipt).await;
        assert!(
            matches!(rx.try_recv(),Ok(Event::MessageReceiptUpdate(v)) if v.len()==2 && v[1]["key"]["id"]=="b")
        );
    }
}

pub(super) fn own_device(node: &BinaryNode, me: Option<&crate::Contact>) -> bool {
    let Some(me) = me else { return false };
    let from = jid_normalized_user(node.attr("from").unwrap_or_default());
    !from.is_empty()
        && (from == jid_normalized_user(&me.id)
            || me
                .lid
                .as_deref()
                .is_some_and(|lid| from == jid_normalized_user(lid)))
        && children(node, "enc")
            .iter()
            .any(|n| matches!(n.attr("type"), Some("msg" | "pkmsg")))
        && child(node, "plaintext").is_none()
}
