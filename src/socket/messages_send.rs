use crate::error::{BugleysError, Result};
use crate::signal::SenderKeyName;
use crate::types::{AccountDetails, WAMessageKey};
use crate::wa_binary::{
    are_jids_same_user, get_binary_node_child, get_binary_node_children, is_hosted_lid_user,
    is_hosted_pn_user, is_jid_broadcast, is_jid_group, is_jid_meta_ai, is_jid_status_broadcast,
    is_lid_user, is_pn_user, jid_decode, jid_normalized_user, BinaryNode, S_WHATSAPP_NET,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaConnHost {
    pub hostname: String,
    pub max_content_length_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaConnInfo {
    pub auth: String,
    pub ttl: u64,
    pub hosts: Vec<MediaConnHost>,
}

pub fn build_refresh_media_conn_iq(tag: &str) -> BinaryNode {
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("xmlns", "w:m")
        .with_attr("type", "set")
        .with_attr("to", S_WHATSAPP_NET)
        .with_children(vec![BinaryNode::new("media_conn")])
}

pub fn parse_media_conn_response(result: &BinaryNode) -> Option<MediaConnInfo> {
    let mc = get_binary_node_child(result, "media_conn")?;
    let auth = mc.attr("auth")?.to_string();
    let ttl = mc.attr("ttl").and_then(|s| s.parse().ok()).unwrap_or(0);
    let hosts = get_binary_node_children(mc, "host")
        .into_iter()
        .filter_map(|h| {
            Some(MediaConnHost {
                hostname: h.attr("hostname")?.to_string(),
                max_content_length_bytes: h
                    .attr("maxContentLengthBytes")
                    .and_then(|s| s.parse().ok()),
            })
        })
        .collect();
    Some(MediaConnInfo { auth, ttl, hosts })
}

pub fn build_receipt_node(
    to_jid: &str,
    message_ids: &[String],
    receipt_type: Option<&str>,
    participant: Option<&str>,
) -> BinaryNode {
    let (primary_id, extra_ids) = match message_ids.split_first() {
        Some((first, rest)) => (first.as_str(), rest),
        None => ("", &[][..]),
    };
    let mut node = BinaryNode::new("receipt")
        .with_attr("id", primary_id)
        .with_attr("to", to_jid);
    if let Some(t) = receipt_type {
        node = node.with_attr("type", t);
    }
    if matches!(receipt_type, Some("read" | "read-self")) {
        node = node.with_attr(
            "t",
            crate::utils::generics::unix_timestamp_seconds().to_string(),
        );
    }
    if is_jid_status_broadcast(to_jid) {
        node = node.with_attr("class", "status")
    }
    if let Some(p) = participant {
        if receipt_type == Some("sender") && direct_recipient(to_jid) {
            node = node
                .with_attr("recipient", jid_normalized_user(to_jid))
                .with_attr("to", p);
        } else {
            node = node.with_attr("participant", p);
        }
    }
    if !extra_ids.is_empty() {
        let items = extra_ids
            .iter()
            .map(|id| BinaryNode::new("item").with_attr("id", id.clone()))
            .collect();
        node = node.with_children(vec![BinaryNode::new("list").with_children(items)]);
    }
    node
}

pub fn build_fetch_prekeys_iq(tag: &str, user_jids: &[String]) -> BinaryNode {
    let users = user_jids
        .iter()
        .map(|jid| BinaryNode::new("user").with_attr("jid", jid.clone()))
        .collect();
    BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("xmlns", "encrypt")
        .with_attr("type", "get")
        .with_attr("to", S_WHATSAPP_NET)
        .with_children(vec![BinaryNode::new("key").with_children(users)])
}

pub fn build_participant_enc_node(
    to_jid: &str,
    enc_type: &str,
    ciphertext: &[u8],
    mediatype: Option<&str>,
) -> BinaryNode {
    let mut enc = BinaryNode::new("enc")
        .with_attr("v", "2")
        .with_attr("type", enc_type)
        .with_bytes(ciphertext.to_vec());
    if let Some(mt) = mediatype {
        enc = enc.with_attr("mediatype", mt);
    }
    BinaryNode::new("to")
        .with_attr("jid", to_jid)
        .with_children(vec![enc])
}

pub fn build_relay_message_stanza(
    id: &str,
    to_jid: &str,
    msg_type: &str,
    participants: Vec<BinaryNode>,
) -> BinaryNode {
    BinaryNode::new("message")
        .with_attr("id", id)
        .with_attr("to", to_jid)
        .with_attr("type", msg_type)
        .with_children(vec![
            BinaryNode::new("participants").with_children(participants)
        ])
}

pub fn is_lid_family_jid(jid: &str) -> bool {
    is_lid_user(jid) || is_hosted_lid_user(jid)
}

pub fn is_own_device_jid(device_jid: &str, me_id: Option<&str>, me_lid: Option<&str>) -> bool {
    if is_lid_family_jid(device_jid) {
        me_lid.is_some_and(|lid| are_jids_same_user(device_jid, lid))
    } else {
        me_id.is_some_and(|id| are_jids_same_user(device_jid, id))
    }
}

pub fn is_exact_sender_device_jid(
    device_jid: &str,
    me_id: Option<&str>,
    me_lid: Option<&str>,
) -> bool {
    let Some(device) = jid_decode(device_jid) else {
        return false;
    };
    let own = if is_lid_family_jid(device_jid) {
        me_lid
    } else {
        me_id
    };
    let Some(own) = own.and_then(jid_decode) else {
        return false;
    };
    device.user == own.user && device.device.unwrap_or(0) == own.device.unwrap_or(0)
}

pub fn group_sender_identity(
    addressing_mode: &str,
    me_id: Option<&str>,
    me_lid: Option<&str>,
) -> Option<String> {
    if addressing_mode == "lid" {
        if let Some(lid) = me_lid {
            return Some(lid.to_string());
        }
    }
    me_id.map(ToString::to_string)
}

pub fn sender_key_name_for_identity(
    group_jid: &str,
    identity_jid: &str,
    fallback_device: u32,
) -> SenderKeyName {
    let decoded = jid_decode(identity_jid);
    let sender_user = decoded
        .as_ref()
        .map(|d| d.user.clone())
        .unwrap_or_else(|| identity_jid.to_string());
    let sender_device = decoded
        .as_ref()
        .and_then(|d| d.device)
        .map(u32::from)
        .unwrap_or(fallback_device);
    SenderKeyName::new(group_jid, sender_user, sender_device)
}

pub fn should_include_device_identity(is_retry_resend: bool, enc_types: &[&str]) -> bool {
    is_retry_resend || enc_types.contains(&"pkmsg")
}

pub fn build_device_identity_node(account: Option<&AccountDetails>) -> Option<BinaryNode> {
    let account = account?;
    let encoded =
        crate::utils::validate_connection::encode_signed_device_identity(account, true).ok()?;
    if encoded.is_empty() {
        return None;
    }
    Some(BinaryNode::new("device-identity").with_bytes(encoded))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryReceiptRequest {
    pub remote_jid: String,
    pub participant: String,
    pub ids: Vec<String>,
    pub retry_id: String,
    pub count: usize,
    pub error_code: Option<u8>,
    pub from_me: bool,
}

pub fn parse_retry_receipt(
    node: &BinaryNode,
    me_id: Option<&str>,
    me_lid: Option<&str>,
) -> Option<RetryReceiptRequest> {
    if node.tag != "receipt" || node.attr("type") != Some("retry") {
        return None;
    }
    let retry_node = get_binary_node_child(node, "retry")?;
    let from = node.attr("from")?;
    let id = node.attr("id")?;
    let participant_attr = node.attr("participant");
    let sender_jid = participant_attr.unwrap_or(from);
    let sender_is_me = is_own_device_jid(sender_jid, me_id, me_lid);
    let recipient = node.attr("recipient");
    let remote_jid = if !sender_is_me || is_jid_group(from) || is_jid_broadcast(from) {
        from.to_string()
    } else {
        recipient.unwrap_or(from).to_string()
    };
    let from_me = recipient.is_none() || sender_is_me;
    let mut ids = vec![id.to_string()];
    if let Some(list) = get_binary_node_child(node, "list") {
        for item in get_binary_node_children(list, "item") {
            if let Some(item_id) = item.attr("id") {
                ids.push(item_id.to_string());
            }
        }
    }
    for item in get_binary_node_children(node, "item") {
        if let Some(item_id) = item.attr("id") {
            ids.push(item_id.to_string());
        }
    }
    Some(RetryReceiptRequest {
        remote_jid,
        participant: sender_jid.to_string(),
        ids,
        retry_id: retry_node.attr("id").unwrap_or(id).to_string(),
        count: retry_node
            .attr("count")
            .and_then(|c| c.parse().ok())
            .unwrap_or(1),
        error_code: retry_node.attr("error").and_then(|c| c.parse().ok()),
        from_me,
    })
}

fn direct_recipient(jid: &str) -> bool {
    is_pn_user(jid)
        || is_lid_user(jid)
        || is_hosted_pn_user(jid)
        || is_hosted_lid_user(jid)
        || is_jid_meta_ai(jid)
}

#[derive(Default)]
struct ReceiptBatch {
    ids: Vec<String>,
    fallback_pn: Option<String>,
}

impl super::WASocket {
    fn receipt(
        &self,
        jid: &str,
        participant: Option<&str>,
        ids: &[String],
        kind: Option<&str>,
        fallback: Option<String>,
    ) -> Result<BinaryNode> {
        if ids.is_empty() || ids.iter().any(String::is_empty) {
            return Err(BugleysError::boom(400, "Missing ids in receipt"));
        }
        if kind == Some("sender") && direct_recipient(jid) && participant.is_none() {
            return Err(BugleysError::boom(400, "Missing sender participant"));
        }
        let mut node = build_receipt_node(jid, ids, kind, participant);
        if is_jid_status_broadcast(jid) && kind == Some("read") {
            if let Some(lid) = participant.filter(|p| is_lid_user(p) || is_hosted_lid_user(p)) {
                if let Some(pn) = self
                    .signal_repository
                    .lid_mapping
                    .get_pn_for_lid(lid)
                    .or(fallback)
                    .filter(|p| is_pn_user(p) || is_hosted_pn_user(p))
                {
                    node = node.with_attr("peer_participant_pn", jid_normalized_user(&pn));
                }
            }
        }
        Ok(node)
    }

    pub async fn send_receipt(
        &self,
        jid: &str,
        participant: Option<&str>,
        ids: &[String],
        kind: Option<&str>,
    ) -> Result<()> {
        self.send_node(&self.receipt(jid, participant, ids, kind, None)?)
            .await
    }

    pub async fn send_receipts(&self, keys: &[WAMessageKey], kind: Option<&str>) -> Result<()> {
        let mut batches = std::collections::BTreeMap::new();
        for key in keys {
            let (Some(jid), Some(id)) = (key.remote_jid.as_deref(), key.id.as_deref()) else {
                continue;
            };
            if key.from_me == Some(true) || jid.is_empty() || id.is_empty() {
                continue;
            }
            let participant = key.participant.as_deref();
            let psa = is_jid_status_broadcast(jid)
                && participant
                    .and_then(jid_decode)
                    .is_some_and(|p| p.user == "0");
            let effective = if psa && kind == Some("read") {
                Some("read-self")
            } else {
                kind
            };
            let batch = batches
                .entry((jid, participant, effective))
                .or_insert_with(ReceiptBatch::default);
            batch.ids.push(id.to_owned());
            if batch.fallback_pn.is_none() {
                batch.fallback_pn = key
                    .participant_alt
                    .clone()
                    .filter(|p| is_pn_user(p) || is_hosted_pn_user(p));
            }
        }
        for ((jid, participant, kind), batch) in batches {
            self.send_node(&self.receipt(jid, participant, &batch.ids, kind, batch.fallback_pn)?)
                .await?;
        }
        Ok(())
    }

    pub async fn read_messages(&self, keys: &[WAMessageKey]) -> Result<()> {
        let reply = self.fetch_privacy_settings().await?;
        let public = get_binary_node_child(&reply, "privacy").is_some_and(|privacy| {
            get_binary_node_children(privacy, "category")
                .iter()
                .any(|n| n.attr("name") == Some("readreceipts") && n.attr("value") == Some("all"))
        });
        self.send_receipts(keys, Some(if public { "read" } else { "read-self" }))
            .await
    }
}
