use super::WASocket;
use crate::wa_binary::{
    get_binary_node_child as child, get_binary_node_child_string as text,
    get_binary_node_children as children, jid_normalized_user, BinaryNode as Node, BinaryNodeAttrs,
    BinaryNodeContent, S_WHATSAPP_NET,
};
use crate::wa_usync::{USyncQuery, USyncQueryResult, USyncUser};
use crate::{BugleysError, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn iq(namespace: &str, kind: &str) -> Node {
    Node::new("iq")
        .with_attr("to", S_WHATSAPP_NET)
        .with_attr("xmlns", namespace)
        .with_attr("type", kind)
}

fn about_input(status: &str, emoji: Option<&str>, duration: Option<u32>) -> Result<Value> {
    if duration == Some(0) {
        return Err(BugleysError::boom(400, "Duration must be positive"));
    }
    let emoji = emoji.filter(|e| !e.is_empty());
    let seconds = if status.is_empty() && emoji.is_none() {
        0
    } else {
        duration.map(i64::from).unwrap_or(-1)
    };
    let mut input =
        json!({"text":(!status.is_empty()).then_some(status),"ephemeral_duration_sec":seconds});
    if let Some(e) = emoji {
        input["emoji"] = json!({"content":e});
    }
    Ok(json!({"input":input}))
}

#[derive(Debug, Default)]
pub struct BusinessProfileUpdate {
    pub address: Option<String>,
    pub email: Option<String>,
    pub description: Option<String>,
    pub websites: Option<Vec<String>>,
    pub hours: Option<(String, Vec<BinaryNodeAttrs>)>,
}
impl BusinessProfileUpdate {
    fn nodes(self) -> Vec<Node> {
        let mut nodes = Vec::new();
        for (tag, value) in [
            ("address", self.address),
            ("email", self.email),
            ("description", self.description),
        ] {
            if let Some(content) = value {
                nodes.push(Node::new(tag).with_text(content));
            }
        }
        if let Some(urls) = self.websites {
            if urls.is_empty() {
                nodes.push(Node::new("website"));
            }
            nodes.extend(
                urls.into_iter()
                    .map(|url| Node::new("website").with_text(url)),
            );
        }
        if let Some((timezone, days)) = self.hours {
            nodes.push(
                Node::new("business_hours")
                    .with_attr("timezone", timezone)
                    .with_children(
                        days.into_iter()
                            .map(|attrs| Node::new("business_hours_config").with_attrs(attrs))
                            .collect(),
                    ),
            );
        }
        nodes
    }
}

pub fn parse_business_profile(reply: &Node) -> Option<Value> {
    let profile = child(child(reply, "business_profile")?, "profile")?;
    let sites: Vec<_> = children(profile, "website")
        .iter()
        .filter_map(|node| match &node.content {
            Some(BinaryNodeContent::String(s)) => Some(s.clone()),
            Some(BinaryNodeContent::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        })
        .filter(|s| !s.is_empty())
        .collect();
    let hours = child(profile, "business_hours");
    let days: Vec<_> = hours
        .into_iter()
        .flat_map(|h| children(h, "business_hours_config"))
        .map(|n| &n.attrs)
        .collect();
    Some(
        json!({"wid":profile.attr("jid"),"address":text(profile,"address"),"description":text(profile,"description").unwrap_or_default(),"website":sites,"email":text(profile,"email"),"category":child(profile,"categories").and_then(|c|text(c,"category")),"business_hours":{"timezone":hours.and_then(|h|h.attr("timezone")),"business_config":days}}),
    )
}

impl WASocket {
    pub async fn update_profile_status_with_options(
        &self,
        status: &str,
        emoji: Option<&str>,
        duration: Option<u32>,
    ) -> Result<()> {
        let result = self
            .execute_w_mex_query(
                &about_input(status, emoji, duration)?,
                "9152604461510864",
                Some("xwa2_update_text_status"),
            )
            .await?;
        if result["result"] != "SUCCESS" {
            return Err(BugleysError::boom(400, "Failed to update profile status"));
        }
        Ok(())
    }
    async fn sync_profiles(
        &self,
        mut query: USyncQuery,
        jids: &[&str],
    ) -> Result<USyncQueryResult> {
        if jids.is_empty() {
            return Ok(Default::default());
        }
        for jid in jids {
            query = query.with_user(USyncUser::new().with_id(*jid));
        }
        self.execute_usync_query(&query)
            .await?
            .ok_or_else(|| BugleysError::boom(502, "Invalid USync result"))
    }
    pub async fn fetch_disappearing_duration(&self, jids: &[&str]) -> Result<USyncQueryResult> {
        self.sync_profiles(USyncQuery::new().with_disappearing_mode_protocol(), jids)
            .await
    }
    pub async fn fetch_usernames(&self, jids: &[&str]) -> Result<USyncQueryResult> {
        self.sync_profiles(USyncQuery::new().with_username_protocol(), jids)
            .await
    }
    pub async fn fetch_status(&self, jids: &[&str]) -> Result<BTreeMap<String, Value>> {
        let users: BTreeSet<_> = jids.iter().map(|jid| jid_normalized_user(jid)).collect();
        let mut found = BTreeMap::new();
        if users.is_empty() {
            return Ok(found);
        }
        let input: Vec<_> = users.iter().map(|jid| json!({"jid":jid})).collect();
        if let Ok(Value::Array(entries)) = self
            .execute_w_mex_query(
                &json!({"input":input}),
                "24072923595647473",
                Some("xwa2_text_status_list"),
            )
            .await
        {
            for entry in entries {
                if let Some(jid) = entry["jid"].as_str() {
                    let number =
                        |v: &Value| v.as_u64().or_else(|| v.as_str()?.parse().ok()).unwrap_or(0);
                    let mut status =
                        json!({"status":entry["text"],"setAt":number(&entry["last_update_time"])});
                    if let Some(emoji) = entry["emoji"]["content"].as_str() {
                        status["emoji"] = json!(emoji);
                    }
                    let duration = number(&entry["ephemeral_duration_sec"]);
                    if duration > 0 {
                        status["duration"] = json!(duration);
                    }
                    found.insert(jid_normalized_user(jid), status);
                }
            }
        }
        let missing: Vec<_> = users
            .iter()
            .filter(|id| {
                found.get(*id).is_none_or(|s| {
                    s["status"].as_str().unwrap_or_default().is_empty() && s["emoji"].is_null()
                })
            })
            .map(String::as_str)
            .collect();
        match self
            .sync_profiles(USyncQuery::new().with_status_protocol(), &missing)
            .await
        {
            Ok(sync) => {
                for item in sync.list {
                    if let (Some(id), Some(status)) =
                        (item.get("id").and_then(Value::as_str), item.get("status"))
                    {
                        let id = jid_normalized_user(id);
                        if !found.contains_key(&id)
                            || status["status"].as_str().is_some_and(|s| !s.is_empty())
                        {
                            found.insert(id, status.clone());
                        }
                    }
                }
            }
            Err(e) if missing.iter().any(|id| !found.contains_key(*id)) => return Err(e),
            Err(_) => {}
        }
        Ok(found)
    }
    pub async fn profile_picture_url(
        &self,
        jid: &str,
        preview: bool,
        timeout_ms: Option<u64>,
    ) -> Result<Option<String>> {
        let node = iq("w:profile:picture", "get")
            .with_attr("target", jid_normalized_user(jid))
            .with_children(vec![Node::new("picture")
                .with_attr("type", if preview { "preview" } else { "image" })
                .with_attr("query", "url")]);
        let reply = self.query(node, timeout_ms).await?;
        Ok(child(&reply, "picture")
            .and_then(|n| n.attr("url"))
            .map(str::to_owned))
    }
    async fn set_picture(&self, jid: &str, jpeg: Option<&[u8]>) -> Result<()> {
        let target = jid_normalized_user(jid);
        if target.is_empty() || jpeg.is_some_and(|b| b.is_empty()) {
            return Err(BugleysError::boom(400, "Missing JID or picture"));
        }
        let own = self.creds.lock().await.me.as_ref().is_some_and(|me| {
            jid_normalized_user(&me.id) == target
                || me
                    .lid
                    .as_deref()
                    .is_some_and(|s| jid_normalized_user(s) == target)
        });
        let mut node = iq("w:profile:picture", "set");
        if !own {
            node = node.with_attr("target", target);
        }
        if let Some(data) = jpeg {
            node = node.with_children(vec![Node::new("picture")
                .with_attr("type", "image")
                .with_bytes(data)]);
        }
        self.query(node, None).await?;
        Ok(())
    }
    /// Takes already cropped JPEG data.
    pub async fn update_profile_picture(&self, jid: &str, jpeg: &[u8]) -> Result<()> {
        self.set_picture(jid, Some(jpeg)).await
    }
    pub async fn remove_profile_picture(&self, jid: &str) -> Result<()> {
        self.set_picture(jid, None).await
    }
    pub async fn create_call_link(
        &self,
        media: &str,
        start_time: Option<u64>,
        timeout_ms: Option<u64>,
    ) -> Result<Option<String>> {
        if !matches!(media, "video" | "audio") {
            return Err(BugleysError::boom(400, "Expected video or audio"));
        }
        let mut link = Node::new("link_create").with_attr("media", media);
        if let Some(t) = start_time {
            link = link.with_children(vec![
                Node::new("event").with_attr("start_time", t.to_string())
            ]);
        }
        let result = self
            .query(
                Node::new("call")
                    .with_attr("to", "@call")
                    .with_children(vec![link]),
                timeout_ms,
            )
            .await?;
        Ok(child(&result, "link_create")
            .and_then(|n| n.attr("token"))
            .map(str::to_owned))
    }
    pub async fn get_bot_list_v2(&self) -> Result<Vec<Value>> {
        let reply = self
            .query(
                iq("bot", "get").with_children(vec![Node::new("bot").with_attr("v", "2")]),
                None,
            )
            .await?;
        Ok(child(&reply, "bot")
            .into_iter()
            .flat_map(|b| children(b, "section"))
            .filter(|s| s.attr("type") == Some("all"))
            .flat_map(|s| children(s, "bot"))
            .map(|n| json!({"jid":n.attr("jid"),"personaId":n.attr("persona_id")}))
            .collect())
    }
    pub async fn clean_dirty_bits(&self, kind: &str, timestamp: Option<u64>) -> Result<()> {
        let mut clean = Node::new("clean").with_attr("type", kind);
        if let Some(t) = timestamp {
            clean = clean.with_attr("timestamp", t.to_string());
        }
        self.send_node(
            &iq("urn:xmpp:whatsapp:dirty", "set")
                .with_attr("id", self.generate_message_tag())
                .with_children(vec![clean]),
        )
        .await
    }
    pub async fn get_business_profile(&self, jid: &str) -> Result<Option<Value>> {
        let req = Node::new("business_profile")
            .with_attr("v", "244")
            .with_children(vec![Node::new("profile").with_attr("jid", jid)]);
        let reply = self
            .query(iq("w:biz", "get").with_children(vec![req]), None)
            .await?;
        Ok(parse_business_profile(&reply))
    }
    async fn business_delta(&self, nodes: Vec<Node>) -> Result<Node> {
        let delta = Node::new("business_profile")
            .with_attr("v", "3")
            .with_attr("mutation_type", "delta")
            .with_children(nodes);
        self.query(iq("w:biz", "set").with_children(vec![delta]), None)
            .await
    }
    pub async fn update_business_profile(&self, patch: BusinessProfileUpdate) -> Result<Node> {
        self.business_delta(patch.nodes()).await
    }
    pub async fn remove_cover_photo(&self, id: &str) -> Result<Node> {
        self.business_delta(vec![Node::new("cover_photo")
            .with_attr("op", "delete")
            .with_attr("id", id)])
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_durations() {
        assert_eq!(
            about_input("", None, None).unwrap()["input"]["ephemeral_duration_sec"],
            0
        );
        assert_eq!(
            about_input("Hola", None, None).unwrap()["input"]["ephemeral_duration_sec"],
            -1
        );
        assert_eq!(
            about_input("", Some("🌙"), Some(60)).unwrap()["input"]["emoji"]["content"],
            "🌙"
        );
        assert!(about_input("Hola", None, Some(0)).is_err());
    }
    #[test]
    fn profile_delta() {
        assert!(BusinessProfileUpdate::default().nodes().is_empty());
        let clear = BusinessProfileUpdate {
            websites: Some(vec![]),
            ..Default::default()
        };
        assert_eq!(clear.nodes(), [Node::new("website")]);
        let reply = Node::new("iq").with_children(vec![Node::new("business_profile")
            .with_children(vec![Node::new("profile").with_children(vec![
                Node::new("website").with_bytes(b"one".to_vec()),
                Node::new("website").with_text("two"),
            ])])]);
        assert_eq!(
            parse_business_profile(&reply).unwrap()["website"],
            json!(["one", "two"])
        );
    }
}
