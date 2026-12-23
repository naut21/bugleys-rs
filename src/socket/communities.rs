use super::{groups::parse_group, WASocket, G_US};
use crate::utils::generics::{generate_message_id, generate_message_id_v2};
use crate::wa_binary::{
    get_binary_node_child as child, get_binary_node_children as children, BinaryNode as Node,
    BinaryNodeAttrs,
};
use crate::{
    BaileysEvent, BugleysError, GroupMetadata, GroupParticipantAction, GroupSetting, Result,
};
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct LinkedGroups {
    pub community_jid: String,
    pub is_community: bool,
    pub linked_groups: Vec<GroupMetadata>,
}

pub fn participating(reply: &Node) -> BTreeMap<String, GroupMetadata> {
    let (list, tag) = match child(reply, "communities") {
        Some(list) => (list, "community"),
        None => match child(reply, "groups") {
            Some(list) => (list, "group"),
            None => return BTreeMap::new(),
        },
    };
    children(list, tag)
        .into_iter()
        .filter(|g| g.attr("error").is_none())
        .filter_map(parse_group)
        .filter(|m| m.is_community == Some(true))
        .map(|m| (m.id.clone(), m))
        .collect()
}

fn create(subject: &str, description: &str) -> Node {
    Node::new("create")
        .with_attr("subject", subject)
        .with_children(vec![
            Node::new("description")
                .with_attr("id", &generate_message_id()[..12])
                .with_children(vec![Node::new("body").with_bytes(description.as_bytes())]),
            Node::new("parent").with_attr("default_membership_approval_mode", "request_required"),
            Node::new("allow_non_admin_sub_group_creation"),
            Node::new("create_general_chat"),
        ])
}

impl WASocket {
    pub async fn community_metadata(&self, jid: &str) -> Result<GroupMetadata> {
        self.group_metadata(jid)
            .await?
            .ok_or_else(|| BugleysError::boom(502, "Missing community"))
    }
    pub async fn community_fetch_all_participating(
        &self,
    ) -> Result<BTreeMap<String, GroupMetadata>> {
        let reply = self
            .group_query(
                G_US,
                "get",
                Node::new("participating")
                    .with_children(vec![Node::new("participants"), Node::new("description")]),
            )
            .await?;
        let data = participating(&reply);
        for m in data.values() {
            super::groups::learn_group_mappings(&self.signal_repository, m);
        }
        let updates = data
            .values()
            .map(serde_json::to_value)
            .collect::<serde_json::Result<Vec<_>>>()?;
        let _ = self.event_tx.send(BaileysEvent::GroupsUpdate(updates));
        Ok(data)
    }
    async fn create_linked(&self, node: Node) -> Result<GroupMetadata> {
        let reply = self.group_query(G_US, "set", node).await?;
        let created = self.read_metadata(&reply)?;
        self.community_metadata(&created.id).await
    }
    pub async fn community_create(
        &self,
        subject: &str,
        description: &str,
    ) -> Result<GroupMetadata> {
        self.create_linked(create(subject, description)).await
    }
    pub async fn community_create_group(
        &self,
        subject: &str,
        participants: &[String],
        parent: &str,
    ) -> Result<GroupMetadata> {
        let mut entries: Vec<_> = participants
            .iter()
            .map(|p| Node::new("participant").with_attr("jid", p))
            .collect();
        entries.push(Node::new("linked_parent").with_attr("jid", parent));
        self.create_linked(
            Node::new("create")
                .with_attr("subject", subject)
                .with_attr("key", generate_message_id_v2(None))
                .with_children(entries),
        )
        .await
    }
    pub async fn community_leave(&self, jid: &str) -> Result<()> {
        self.group_query(
            G_US,
            "set",
            Node::new("leave").with_children(vec![
                Node::new("linked_groups").with_attr("parent_group_jid", jid)
            ]),
        )
        .await?;
        Ok(())
    }
    pub async fn community_unlink_group(&self, parent: &str, group: &str) -> Result<()> {
        self.group_query(
            parent,
            "set",
            Node::new("unlink")
                .with_attr("unlink_type", "sub_group")
                .with_children(vec![Node::new("group").with_attr("jid", group)]),
        )
        .await?;
        Ok(())
    }
    pub async fn community_fetch_linked_groups(&self, jid: &str) -> Result<LinkedGroups> {
        let meta = self.community_metadata(jid).await?;
        let is_community = meta.linked_parent.is_none();
        let community_jid = meta.linked_parent.unwrap_or(meta.id);
        let reply = self
            .group_query(&community_jid, "get", Node::new("sub_groups"))
            .await?;
        let linked_groups = child(&reply, "sub_groups")
            .into_iter()
            .flat_map(|n| children(n, "group"))
            .filter_map(parse_group)
            .collect();
        Ok(LinkedGroups {
            community_jid,
            is_community,
            linked_groups,
        })
    }
    pub async fn group_accept_invite_v4(
        &self,
        jid: &str,
        code: &str,
        expiration: u64,
        admin: &str,
    ) -> Result<Option<String>> {
        let result = self
            .group_query(
                jid,
                "set",
                Node::new("accept")
                    .with_attr("code", code)
                    .with_attr("expiration", expiration.to_string())
                    .with_attr("admin", admin),
            )
            .await?;
        Ok(result.attr("from").map(str::to_owned))
    }
    pub async fn community_accept_invite_v4(
        &self,
        jid: &str,
        code: &str,
        expiration: u64,
        admin: &str,
    ) -> Result<Option<String>> {
        self.group_accept_invite_v4(jid, code, expiration, admin)
            .await
    }
    pub async fn community_update_subject(&self, jid: &str, subject: &str) -> Result<Node> {
        self.group_update_subject(jid, subject).await
    }
    pub async fn community_update_description(
        &self,
        jid: &str,
        description: Option<&str>,
    ) -> Result<()> {
        self.group_update_description(jid, description).await
    }
    pub async fn community_request_participants_list(
        &self,
        jid: &str,
    ) -> Result<Vec<BinaryNodeAttrs>> {
        self.group_request_participants_list(jid).await
    }
    pub async fn community_request_participants_update(
        &self,
        jid: &str,
        participants: &[String],
        approve: bool,
    ) -> Result<Vec<(String, String)>> {
        self.group_request_participants_update(jid, participants, approve)
            .await
    }
    pub async fn community_participants_update(
        &self,
        jid: &str,
        participants: &[String],
        action: GroupParticipantAction,
    ) -> Result<Node> {
        self.group_participants_update(jid, participants, action)
            .await
    }
    pub async fn community_invite_code(&self, jid: &str) -> Result<Option<String>> {
        self.group_invite_code(jid).await
    }
    pub async fn community_revoke_invite(&self, jid: &str) -> Result<Option<String>> {
        self.group_revoke_invite(jid).await
    }
    pub async fn community_accept_invite(&self, code: &str) -> Result<Option<String>> {
        self.group_accept_invite(code).await
    }
    pub async fn community_revoke_invite_v4(&self, jid: &str, invited: &str) -> Result<bool> {
        self.group_revoke_invite_v4(jid, invited).await
    }
    pub async fn community_get_invite_info(&self, code: &str) -> Result<GroupMetadata> {
        self.group_get_invite_info(code).await
    }
    pub async fn community_toggle_ephemeral(&self, jid: &str, seconds: u64) -> Result<()> {
        self.group_toggle_ephemeral(jid, seconds).await
    }
    pub async fn community_setting_update(&self, jid: &str, setting: GroupSetting) -> Result<Node> {
        self.group_setting_update(jid, setting).await
    }
    pub async fn community_member_add_mode(&self, jid: &str, mode: &str) -> Result<()> {
        self.group_member_add_mode(jid, mode).await
    }
    pub async fn community_join_approval_mode(&self, jid: &str, enabled: bool) -> Result<()> {
        self.group_join_approval_mode(jid, enabled).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn community_shapes() {
        for (list, tag) in [("groups", "group"), ("communities", "community")] {
            let data = participating(
                &Node::new("iq").with_children(vec![Node::new(list).with_children(vec![
                    Node::new(tag)
                        .with_attr("id", "42")
                        .with_children(if tag == "group" {
                            vec![Node::new("parent")]
                        } else {
                            vec![]
                        }),
                    Node::new("group").with_attr("id", "99"),
                    Node::new(tag)
                        .with_attr("id", "1")
                        .with_attr("error", "403"),
                ])]),
            );
            assert_eq!(data.len(), 1);
            assert_eq!(data["42@g.us"].is_community, Some(true));
        }
    }
    #[test]
    fn create_shape() {
        let req = create("Familia", "¡Hola!");
        let desc = child(&req, "description").unwrap();
        assert_eq!(desc.attr("id").unwrap().len(), 12);
        assert_eq!(
            crate::wa_binary::get_binary_node_child_string(desc, "body").unwrap(),
            "¡Hola!"
        );
        assert_eq!(
            child(&req, "parent")
                .unwrap()
                .attr("default_membership_approval_mode"),
            Some("request_required")
        );
    }
}
