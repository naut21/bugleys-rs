use super::WASocket;
use crate::error::{BugleysError, Result};
use crate::utils::generics::generate_message_id_v2;
use crate::wa_binary::{get_binary_node_child, BinaryNode, S_WHATSAPP_NET};
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};

pub fn newsletter_invite_code(input: &str) -> &str {
    static LINK: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?i)^(?:https?://)?(?:www\.)?whatsapp\.com/channel/([^/?#]+)").unwrap()
    });
    let input = input.trim();
    LINK.captures(input)
        .and_then(|c| c.get(1))
        .map_or(input, |s| s.as_str())
}

pub fn parse_newsletter_metadata(reply: &Value) -> Option<Value> {
    let mut result = if reply["id"].is_string() {
        reply
    } else {
        reply.get("result")?
    }
    .clone();
    result.get("id")?.as_str()?;
    let thread = &result["thread_metadata"];
    let viewer = &result["viewer_metadata"];
    let mut fields = json!({"name":thread["name"]["text"].as_str().unwrap_or_default()});
    for (key, value) in [
        ("description", &thread["description"]["text"]),
        ("invite", &thread["invite"]),
        ("verification", &thread["verification"]),
    ] {
        if !value.is_null() {
            fields[key] = value.clone()
        }
    }
    for (key, value) in [
        ("creation_time", &thread["creation_time"]),
        ("subscribers", &thread["subscribers_count"]),
    ] {
        if let Some(number) = value.as_u64().or_else(|| value.as_str()?.parse().ok()) {
            fields[key] = number.into()
        }
    }
    if let Some(picture) = thread["picture"].as_object() {
        let mut pic = json!({});
        for (name, field) in [("id", "id"), ("direct_path", "directPath")] {
            if let Some(value) = picture.get(name).filter(|v| !v.is_null()) {
                pic[field] = value.clone()
            }
        }
        fields["picture"] = pic;
    }
    let mute = viewer["mute"].as_str().or_else(|| {
        viewer["settings"]
            .as_array()?
            .iter()
            .find(|s| s["type"] == "MUTE_ADMIN_ACTIVITY")?["value"]
            .as_str()
    });
    if let Some(value @ ("ON" | "OFF")) = mute {
        fields["mute_state"] = value.into()
    }
    result.as_object_mut()?.append(fields.as_object_mut()?);
    Some(result)
}

pub fn build_newsletter_messages(
    jid: &str,
    count: u32,
    since: Option<u64>,
    after: Option<u64>,
    before: Option<u64>,
) -> Result<BinaryNode> {
    let cursor = match (after, before) {
        (Some(_), Some(_)) => {
            return Err(BugleysError::boom(400, "Conflicting newsletter cursors"))
        }
        (Some(id), None) => Some(("after", id)),
        (None, Some(id)) => Some(("before", id)),
        _ => None,
    };
    if since.is_some() && cursor.is_none() {
        return Err(BugleysError::boom(400, "Updates require a cursor"));
    }
    let (to, mut child) = match since {
        Some(time) => (
            jid,
            BinaryNode::new("message_updates").with_attr("since", time.to_string()),
        ),
        None => (
            S_WHATSAPP_NET,
            BinaryNode::new("messages")
                .with_attr("type", "jid")
                .with_attr("jid", jid),
        ),
    };
    if let Some((key, id)) = cursor {
        child = child.with_attr(key, id.to_string())
    }
    Ok(BinaryNode::new("iq")
        .with_attr("type", "get")
        .with_attr("xmlns", "newsletter")
        .with_attr("to", to)
        .with_children(vec![child.with_attr("count", count.to_string())]))
}

impl WASocket {
    pub async fn newsletter_metadata(&self, kind: &str, key: &str) -> Result<Option<Value>> {
        let key = if kind.eq_ignore_ascii_case("invite") {
            newsletter_invite_code(key)
        } else {
            key
        };
        let vars = json!({"fetch_creation_time":true,"fetch_full_image":true,"fetch_viewer_metadata":true,"input":{"key":key,"type":kind.to_uppercase()}});
        let reply = self
            .execute_w_mex_query(&vars, "6563316087068696", Some("xwa2_newsletter"))
            .await?;
        Ok(parse_newsletter_metadata(&reply))
    }

    pub async fn newsletter_create(&self, name: &str, description: Option<&str>) -> Result<Value> {
        let vars = json!({"input":{"name":name,"description":description}});
        let reply = self
            .execute_w_mex_query(&vars, "8823471724422422", Some("xwa2_newsletter_create"))
            .await?;
        parse_newsletter_metadata(&reply)
            .ok_or_else(|| BugleysError::boom(400, "Newsletter has no id"))
    }

    pub async fn newsletter_update(&self, jid: &str, mut updates: Value) -> Result<Value> {
        if !updates.is_object() {
            return Err(BugleysError::boom(
                400,
                "Expected newsletter updates object",
            ));
        }
        updates["settings"] = Value::Null;
        self.execute_w_mex_query(
            &json!({"newsletter_id":jid,"updates":updates}),
            "24250201037901610",
            Some("xwa2_newsletter_update"),
        )
        .await
    }

    pub async fn newsletter_fetch_messages(
        &self,
        jid: &str,
        count: u32,
        since: Option<u64>,
        after: Option<u64>,
        before: Option<u64>,
    ) -> Result<BinaryNode> {
        self.query(
            build_newsletter_messages(jid, count, since, after, before)?,
            None,
        )
        .await
    }

    pub async fn subscribe_newsletter_updates(&self, jid: &str) -> Result<Option<String>> {
        let iq = BinaryNode::new("iq")
            .with_attr("type", "set")
            .with_attr("xmlns", "newsletter")
            .with_attr("to", jid)
            .with_children(vec![BinaryNode::new("live_updates").with_children(vec![])]);
        let reply = self.query(iq, None).await?;
        Ok(get_binary_node_child(&reply, "live_updates")
            .and_then(|n| n.attr("duration"))
            .map(str::to_owned))
    }

    pub async fn newsletter_react_message(
        &self,
        jid: &str,
        server_id: &str,
        reaction: Option<&str>,
    ) -> Result<()> {
        let id = generate_message_id_v2(self.creds.lock().await.me.as_ref().map(|m| m.id.as_str()));
        let mut message = BinaryNode::new("message")
            .with_attr("to", jid)
            .with_attr("id", id)
            .with_attr("type", "reaction")
            .with_attr("server_id", server_id);
        let mut child = BinaryNode::new("reaction");
        if let Some(code) = reaction.filter(|s| !s.is_empty()) {
            child = child.with_attr("code", code)
        } else {
            message = message.with_attr("edit", "7")
        }
        let reply = self.query(message.with_children(vec![child]), None).await?;
        if let Some(error) = reply.attr("error") {
            return Err(BugleysError::boom(
                error.parse().unwrap_or(502),
                "Server rejected newsletter reaction",
            ));
        }
        Ok(())
    }
    pub async fn newsletter_follow(&self, jid: &str) -> Result<Value> {
        let result = self
            .execute_w_mex_query(
                &json!({"newsletter_id":jid}),
                "24404358912487870",
                Some("xwa2_newsletter_join_v2"),
            )
            .await?;
        Ok(result)
    }
    pub async fn newsletter_unfollow(&self, jid: &str) -> Result<Value> {
        let result = self
            .execute_w_mex_query(
                &json!({"newsletter_id":jid}),
                "9767147403369991",
                Some("xwa2_newsletter_leave_v2"),
            )
            .await?;
        Ok(result)
    }
    pub async fn newsletter_subscribers(&self, jid: &str) -> Result<Value> {
        let result = self
            .execute_w_mex_query(
                &json!({"newsletter_id":jid}),
                "9783111038412085",
                Some("xwa2_newsletter_subscribers"),
            )
            .await?;
        Ok(result)
    }
    pub async fn newsletter_mute(&self, jid: &str) -> Result<Value> {
        let result = self
            .execute_w_mex_query(
                &json!({"newsletter_id":jid}),
                "29766401636284406",
                Some("xwa2_newsletter_mute_v2"),
            )
            .await?;
        Ok(result)
    }
    pub async fn newsletter_unmute(&self, jid: &str) -> Result<Value> {
        let result = self
            .execute_w_mex_query(
                &json!({"newsletter_id":jid}),
                "9864994326891137",
                Some("xwa2_newsletter_unmute_v2"),
            )
            .await?;
        Ok(result)
    }
    pub async fn newsletter_delete(&self, jid: &str) -> Result<Value> {
        let result = self
            .execute_w_mex_query(
                &json!({"newsletter_id":jid}),
                "30062808666639665",
                Some("xwa2_newsletter_delete_v2"),
            )
            .await?;
        Ok(result)
    }
    pub async fn newsletter_demote(&self, jid: &str, user_id: &str) -> Result<Value> {
        let result = self
            .execute_w_mex_query(
                &json!({"newsletter_id":jid,"user_id":user_id}),
                "6551828931592903",
                Some("xwa2_newsletter_demote"),
            )
            .await?;
        Ok(result)
    }
    pub async fn newsletter_change_owner(&self, jid: &str, user_id: &str) -> Result<Value> {
        let result = self
            .execute_w_mex_query(
                &json!({"newsletter_id":jid,"user_id":user_id}),
                "7341777602580933",
                Some("xwa2_newsletter_change_owner"),
            )
            .await?;
        Ok(result)
    }
    pub async fn newsletter_admin_count(&self, jid: &str) -> Result<Value> {
        let result = self
            .execute_w_mex_query(
                &json!({"newsletter_id":jid}),
                "7130823597031706",
                Some("xwa2_newsletter_admin"),
            )
            .await?;
        Ok(result["admin_count"].clone())
    }
}
