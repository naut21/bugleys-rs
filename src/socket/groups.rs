use super::WASocket;
use crate::error::{BugleysError, Result};
use crate::types::{GroupMetadata, GroupParticipant, GroupParticipantAction, GroupSetting};
use crate::utils::generics::generate_message_id_v2;
use crate::wa_binary::{
    get_binary_node_child, get_binary_node_child_string, get_binary_node_children, BinaryNode,
};
use crate::wa_binary::{jid_normalized_user, BinaryNodeAttrs};

pub const G_US: &str = "@g.us";

pub fn extract_group_metadata(result: &BinaryNode) -> Option<GroupMetadata> {
    parse_group(
        get_binary_node_child(result, "group")
            .or_else(|| get_binary_node_child(result, "community"))?,
    )
}

pub(super) fn learn_group_mappings(
    signal_repository: &crate::signal::SignalRepository,
    meta: &GroupMetadata,
) {
    let pairs: Vec<_> = meta
        .participants
        .iter()
        .filter_map(|p| {
            let other = p.phone_number.as_ref().or(p.lid.as_ref())?;
            Some((p.id.clone(), other.clone()))
        })
        .collect();
    signal_repository.lid_mapping.store_lid_pn_mappings(&pairs);
}

pub(super) fn parse_group(group: &BinaryNode) -> Option<GroupMetadata> {
    let id = group.attr("id").filter(|s| !s.is_empty())?;
    let id = if id.contains('@') {
        id.to_owned()
    } else {
        format!("{id}{G_US}")
    };
    let desc_child = get_binary_node_child(group, "description");
    let desc = desc_child.and_then(|d| get_binary_node_child_string(d, "body"));
    let desc_id = desc_child.and_then(|d| d.attr("id").map(ToString::to_string));
    let desc_owner = desc_child.and_then(|d| d.attr("participant").map(jid_normalized_user));
    let ephemeral_duration = get_binary_node_child(group, "ephemeral")
        .and_then(|e| e.attr("expiration"))
        .and_then(|s| s.parse::<u64>().ok());
    let linked_parent = get_binary_node_child(group, "linked_parent")
        .and_then(|p| p.attr("jid").map(ToString::to_string));

    let participants: Vec<_> = get_binary_node_children(group, "participant")
        .into_iter()
        .filter_map(|p| {
            let id = p.attr("jid")?.to_string();
            Some(GroupParticipant {
                id,
                lid: p.attr("lid").map(ToString::to_string),
                phone_number: p.attr("phone_number").map(ToString::to_string),
                admin: p.attr("type").map(ToString::to_string),
            })
        })
        .collect();

    Some(GroupMetadata {
        id,
        addressing_mode: Some(
            if group.attr("addressing_mode") == Some("lid") {
                "lid"
            } else {
                "pn"
            }
            .into(),
        ),
        owner: group.attr("creator").map(jid_normalized_user),
        owner_pn: group.attr("creator_pn").map(jid_normalized_user),
        subject: group.attr("subject").unwrap_or_default().to_string(),
        subject_owner: group.attr("s_o").map(ToString::to_string),
        subject_owner_pn: group.attr("s_o_pn").map(ToString::to_string),
        subject_time: group.attr("s_t").and_then(|s| s.parse().ok()),
        creation: group.attr("creation").and_then(|s| s.parse().ok()),
        desc,
        desc_owner,
        desc_id,
        restrict: Some(get_binary_node_child(group, "locked").is_some()),
        announce: Some(get_binary_node_child(group, "announcement").is_some()),
        is_community: Some(
            group.tag == "community" || get_binary_node_child(group, "parent").is_some(),
        ),
        is_community_announce: Some(
            get_binary_node_child(group, "default_sub_group").is_some()
                || get_binary_node_child(group, "default_sub_community").is_some(),
        ),
        join_approval_mode: Some(
            get_binary_node_child(group, "membership_approval_mode").is_some(),
        ),
        member_add_mode: Some(
            get_binary_node_child_string(group, "member_add_mode").as_deref()
                == Some("all_member_add"),
        ),
        size: group
            .attr("size")
            .and_then(|s| s.parse().ok())
            .or(Some(participants.len())),
        participants,
        ephemeral_duration,
        linked_parent,
    })
}

pub fn build_group_create_iq(tag: &str, subject: &str, participants: &[String]) -> BinaryNode {
    let mut children = Vec::with_capacity(participants.len());
    for p in participants {
        children.push(BinaryNode::new("participant").with_attr("jid", p.clone()));
    }
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("to", G_US)
        .with_attr("type", "set")
        .with_attr("xmlns", "w:g2")
        .with_children(vec![BinaryNode::new("create")
            .with_attr("subject", subject)
            .with_attr("key", generate_message_id_v2(None))
            .with_children(children)])
}

pub fn build_group_participants_update_iq(
    tag: &str,
    jid: &str,
    participants: &[String],
    action: GroupParticipantAction,
) -> BinaryNode {
    let children = participants
        .iter()
        .map(|p| BinaryNode::new("participant").with_attr("jid", p.clone()))
        .collect();
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("to", jid)
        .with_attr("type", "set")
        .with_attr("xmlns", "w:g2")
        .with_children(vec![
            BinaryNode::new(action.as_str()).with_children(children)
        ])
}

pub fn build_group_setting_update_iq(tag: &str, jid: &str, setting: GroupSetting) -> BinaryNode {
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("to", jid)
        .with_attr("type", "set")
        .with_attr("xmlns", "w:g2")
        .with_children(vec![BinaryNode::new(setting.as_str())])
}

pub fn build_group_subject_iq(tag: &str, jid: &str, subject: &str) -> BinaryNode {
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("to", jid)
        .with_attr("type", "set")
        .with_attr("xmlns", "w:g2")
        .with_children(vec![BinaryNode::new("subject").with_text(subject)])
}

pub fn build_group_leave_iq(tag: &str, jid: &str) -> BinaryNode {
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("to", G_US)
        .with_attr("type", "set")
        .with_attr("xmlns", "w:g2")
        .with_children(vec![BinaryNode::new("leave")
            .with_children(vec![BinaryNode::new("group").with_attr("id", jid)])])
}

pub fn build_group_metadata_iq(tag: &str, jid: &str) -> BinaryNode {
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("to", jid)
        .with_attr("type", "get")
        .with_attr("xmlns", "w:g2")
        .with_children(vec![
            BinaryNode::new("query").with_attr("request", "interactive")
        ])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminReport {
    pub message_id: String,
    pub reporters: Vec<Reporter>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reporter {
    pub jid: String,
    pub timestamp: u64,
}

pub fn extract_group_admin_reports(reply: &BinaryNode) -> Vec<AdminReport> {
    let Some(reports) = get_binary_node_child(reply, "reports") else {
        return Vec::new();
    };
    get_binary_node_children(reports, "report")
        .into_iter()
        .filter_map(|report| {
            let message_id = report
                .attr("message_id")
                .filter(|s| !s.is_empty())?
                .to_owned();
            let reporters = get_binary_node_children(report, "reporter")
                .into_iter()
                .filter_map(|r| {
                    Some(Reporter {
                        jid: r.attr("jid").filter(|s| !s.is_empty())?.to_owned(),
                        timestamp: r
                            .attr("timestamp")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_default(),
                    })
                })
                .collect();
            Some(AdminReport {
                message_id,
                reporters,
            })
        })
        .collect()
}

impl WASocket {
    pub(super) async fn group_query(
        &self,
        jid: &str,
        kind: &str,
        child: BinaryNode,
    ) -> Result<BinaryNode> {
        self.query(
            BinaryNode::new("iq")
                .with_attr("to", jid)
                .with_attr("xmlns", "w:g2")
                .with_attr("type", kind)
                .with_children(vec![child]),
            None,
        )
        .await
    }

    fn learn_group(&self, meta: &GroupMetadata) {
        learn_group_mappings(&self.signal_repository, meta);
    }

    pub(super) fn read_metadata(&self, reply: &BinaryNode) -> Result<GroupMetadata> {
        let meta = extract_group_metadata(reply)
            .ok_or_else(|| BugleysError::boom(502, "Missing group or group id"))?;
        self.learn_group(&meta);
        Ok(meta)
    }

    pub async fn group_update_description(
        &self,
        jid: &str,
        description: Option<&str>,
    ) -> Result<()> {
        let meta = self.group_metadata(jid).await?;
        let mut node = BinaryNode::new("description");
        if let Some(prev) = meta.and_then(|m| m.desc_id) {
            node = node.with_attr("prev", prev)
        }
        node = match description.filter(|s| !s.is_empty()) {
            Some(text) => node
                .with_attr("id", generate_message_id_v2(None))
                .with_children(vec![
                    BinaryNode::new("body").with_bytes(text.as_bytes().to_vec())
                ]),
            None => node.with_attr("delete", "true"),
        };
        self.group_query(jid, "set", node).await?;
        Ok(())
    }

    async fn invite_code(&self, jid: &str, kind: &str) -> Result<Option<String>> {
        let reply = self
            .group_query(jid, kind, BinaryNode::new("invite"))
            .await?;
        Ok(get_binary_node_child(&reply, "invite")
            .and_then(|n| n.attr("code"))
            .map(str::to_owned))
    }

    pub async fn group_invite_code(&self, jid: &str) -> Result<Option<String>> {
        self.invite_code(jid, "get").await
    }

    pub async fn group_revoke_invite(&self, jid: &str) -> Result<Option<String>> {
        self.invite_code(jid, "set").await
    }

    pub async fn group_accept_invite(&self, code: &str) -> Result<Option<String>> {
        let reply = self
            .group_query(
                G_US,
                "set",
                BinaryNode::new("invite").with_attr("code", code),
            )
            .await?;
        Ok(["group", "membership_approval_request", "community"]
            .into_iter()
            .find_map(|tag| {
                get_binary_node_child(&reply, tag)?
                    .attr("jid")
                    .map(str::to_owned)
            }))
    }

    pub async fn group_get_invite_info(&self, code: &str) -> Result<GroupMetadata> {
        let reply = self
            .group_query(
                G_US,
                "get",
                BinaryNode::new("invite").with_attr("code", code),
            )
            .await?;
        self.read_metadata(&reply)
    }

    pub async fn group_revoke_invite_v4(&self, jid: &str, invited: &str) -> Result<bool> {
        let node = BinaryNode::new("revoke").with_children(vec![
            BinaryNode::new("participant").with_attr("jid", invited)
        ]);
        let reply = self.group_query(jid, "set", node).await?;
        Ok(get_binary_node_child(&reply, "revoke").is_none_or(|n| {
            get_binary_node_children(n, "participant")
                .iter()
                .all(|p| p.attr("error").is_none())
        }))
    }

    pub async fn group_toggle_ephemeral(&self, jid: &str, seconds: u64) -> Result<()> {
        let node = if seconds == 0 {
            BinaryNode::new("not_ephemeral")
        } else {
            BinaryNode::new("ephemeral").with_attr("expiration", seconds.to_string())
        };
        self.group_query(jid, "set", node).await?;
        Ok(())
    }

    pub async fn group_member_add_mode(&self, jid: &str, mode: &str) -> Result<()> {
        self.group_query(
            jid,
            "set",
            BinaryNode::new("member_add_mode").with_text(mode),
        )
        .await?;
        Ok(())
    }

    pub async fn group_join_approval_mode(&self, jid: &str, enabled: bool) -> Result<()> {
        let join =
            BinaryNode::new("group_join").with_attr("state", if enabled { "on" } else { "off" });
        self.group_query(
            jid,
            "set",
            BinaryNode::new("membership_approval_mode").with_children(vec![join]),
        )
        .await?;
        Ok(())
    }

    pub async fn group_request_participants_list(&self, jid: &str) -> Result<Vec<BinaryNodeAttrs>> {
        let tag = "membership_approval_requests";
        let reply = self.group_query(jid, "get", BinaryNode::new(tag)).await?;
        let Some(list) = get_binary_node_child(&reply, tag) else {
            return Ok(vec![]);
        };
        Ok(
            get_binary_node_children(list, "membership_approval_request")
                .into_iter()
                .map(|n| n.attrs.clone())
                .collect(),
        )
    }

    pub async fn group_request_participants_update(
        &self,
        jid: &str,
        participants: &[String],
        approve: bool,
    ) -> Result<Vec<(String, String)>> {
        let action = if approve { "approve" } else { "reject" };
        let tag = "membership_requests_action";
        let items = participants
            .iter()
            .map(|jid| BinaryNode::new("participant").with_attr("jid", jid))
            .collect();
        let node =
            BinaryNode::new(tag).with_children(vec![BinaryNode::new(action).with_children(items)]);
        let reply = self.group_query(jid, "set", node).await?;
        let Some(list) =
            get_binary_node_child(&reply, tag).and_then(|n| get_binary_node_child(n, action))
        else {
            return Ok(vec![]);
        };
        Ok(get_binary_node_children(list, "participant")
            .into_iter()
            .filter_map(|p| {
                Some((
                    p.attr("jid")?.to_owned(),
                    p.attr("error").unwrap_or("200").to_owned(),
                ))
            })
            .collect())
    }

    pub async fn group_allow_admin_reports(&self, jid: &str, allow: bool) -> Result<()> {
        self.group_query(
            jid,
            "set",
            BinaryNode::new(if allow {
                "allow_admin_reports"
            } else {
                "not_allow_admin_reports"
            }),
        )
        .await?;
        Ok(())
    }

    pub async fn group_fetch_admin_reports(&self, jid: &str) -> Result<Vec<AdminReport>> {
        let reply = self
            .group_query(jid, "get", BinaryNode::new("reports"))
            .await?;
        Ok(extract_group_admin_reports(&reply))
    }

    pub async fn group_report_message_to_admins(&self, jid: &str, message_id: &str) -> Result<()> {
        if message_id.is_empty() {
            return Err(BugleysError::boom(400, "messageId is required"));
        }
        let report = BinaryNode::new("report").with_attr("message_id", message_id);
        self.group_query(
            jid,
            "set",
            BinaryNode::new("reports").with_children(vec![report]),
        )
        .await?;
        Ok(())
    }

    pub async fn group_member_share_history_mode(
        &self,
        jid: &str,
        all_members: bool,
    ) -> Result<()> {
        let mode = if all_members {
            "ALL_MEMBER_SHARE"
        } else {
            "ADMIN_SHARE"
        };
        let variables =
            serde_json::json!({"group_id":jid,"update":{"member_share_group_history_mode":mode}});
        let result = self
            .execute_w_mex_query(
                &variables,
                "9418211574894172",
                Some("xwa2_group_update_property"),
            )
            .await?;
        if let Some(state) = result["state"].as_str().filter(|s| *s != "ACTIVE") {
            return Err(BugleysError::boom(
                405,
                format!("group property update failed, group is in {state} state"),
            ));
        }
        Ok(())
    }
}

fn group_batches(groups: Vec<(String, usize)>) -> Vec<Vec<BinaryNode>> {
    let mut batches = Vec::new();
    let mut current = Vec::new();
    let mut total = 0usize;
    for (jid, size) in groups {
        if !current.is_empty() && total.saturating_add(size) > 50_000 {
            batches.push(std::mem::take(&mut current));
            total = 0;
        }
        total = total.saturating_add(size);
        current.push(BinaryNode::new("group").with_attr("jid", jid));
    }
    if !current.is_empty() {
        batches.push(current)
    }
    batches
}

impl WASocket {
    pub async fn group_fetch_all_participating(
        &self,
    ) -> Result<std::collections::BTreeMap<String, GroupMetadata>> {
        let request = BinaryNode::new("participating").with_children(vec![
            BinaryNode::new("participants"),
            BinaryNode::new("description"),
        ]);
        let reply = self.group_query(G_US, "get", request).await?;
        let mut groups = std::collections::BTreeMap::new();
        let mut collect = |reply: &BinaryNode| {
            let mut truncated = Vec::new();
            if let Some(list) = get_binary_node_child(reply, "groups") {
                for node in get_binary_node_children(list, "group") {
                    if node.attr("error").is_some() {
                        continue;
                    }
                    let Some(meta) = parse_group(node) else {
                        continue;
                    };
                    if node.attr("truncated") == Some("true") {
                        truncated.push((meta.id, meta.size.unwrap_or_default()));
                    } else {
                        self.learn_group(&meta);
                        groups.insert(meta.id.clone(), meta);
                    }
                }
            }
            truncated
        };
        for batch in group_batches(collect(&reply)) {
            let query = BinaryNode::new("query")
                .with_attr("context", "get_participating_groups_paginated")
                .with_children(batch);
            if let Ok(page) = self.group_query(G_US, "get", query).await {
                collect(&page);
            }
        }
        let updates = groups
            .values()
            .map(serde_json::to_value)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let _ = self
            .event_tx
            .send(crate::types::BaileysEvent::GroupsUpdate(updates));
        Ok(groups)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn split_participant_batches() {
        let groups = [30_000, 20_000, 1, 60_000, 100]
            .into_iter()
            .enumerate()
            .map(|(i, n)| (format!("{i}@g.us"), n))
            .collect();
        let batches = group_batches(groups);
        assert_eq!(
            batches.iter().map(Vec::len).collect::<Vec<_>>(),
            [2, 1, 1, 1]
        );
        assert_eq!(batches[2][0].attr("jid"), Some("3@g.us"));
    }
}
