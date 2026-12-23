use crate::error::Result;
use crate::wa_binary::{
    assert_node_error_free, get_binary_node_child, get_binary_node_child_string,
    get_binary_node_children, BinaryNode, BinaryNodeContent,
};
use crate::wa_usync::user::USyncUser;
use serde_json::{json, Value};

pub trait USyncProtocol: Send + Sync {
    fn name(&self) -> &'static str;
    fn get_query_element(&self) -> BinaryNode;
    fn get_user_element(&self, user: &USyncUser) -> Option<BinaryNode>;
    fn parse(&self, node: &BinaryNode) -> Result<Option<Value>>;
}

pub struct USyncDeviceProtocol;

impl USyncProtocol for USyncDeviceProtocol {
    fn name(&self) -> &'static str {
        "devices"
    }

    fn get_query_element(&self) -> BinaryNode {
        BinaryNode::new("devices").with_attr("version", "2")
    }

    fn get_user_element(&self, _user: &USyncUser) -> Option<BinaryNode> {
        None
    }

    fn parse(&self, node: &BinaryNode) -> Result<Option<Value>> {
        if node.tag != "devices" {
            return Ok(None);
        }
        assert_node_error_free(node)?;
        let mut device_list = Vec::new();
        if let Some(list_node) = get_binary_node_child(node, "device-list") {
            for child in get_binary_node_children(list_node, "device") {
                let id = child
                    .attr("id")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let key_index = child
                    .attr("key-index")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let is_hosted = child.attr("is_hosted") == Some("true");
                device_list.push(json!({
                    "id": id,
                    "keyIndex": key_index,
                    "isHosted": is_hosted,
                }));
            }
        }
        let key_index = get_binary_node_child(node, "key-index-list").map(|ki| {
            let ts = ki
                .attr("ts")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let expected_ts = ki.attr("expected_ts").and_then(|s| s.parse::<u64>().ok());
            json!({
                "timestamp": ts,
                "expectedTimestamp": expected_ts,
            })
        });
        Ok(Some(json!({
            "deviceList": device_list,
            "keyIndex": key_index,
        })))
    }
}

pub struct USyncContactProtocol {
    pub addressing_mode: Option<String>,
}

impl USyncContactProtocol {
    pub fn new(addressing_mode: Option<String>) -> Self {
        Self { addressing_mode }
    }
}

impl USyncProtocol for USyncContactProtocol {
    fn name(&self) -> &'static str {
        "contact"
    }

    fn get_query_element(&self) -> BinaryNode {
        let node = BinaryNode::new("contact");
        if self.addressing_mode.as_deref() == Some("lid") {
            node.with_attr("addressing_mode", "lid")
        } else {
            node
        }
    }

    fn get_user_element(&self, user: &USyncUser) -> Option<BinaryNode> {
        if let Some(phone) = &user.phone {
            return Some(BinaryNode::new("contact").with_text(phone.clone()));
        }
        if let Some(username) = &user.username {
            let mut node = BinaryNode::new("contact").with_attr("username", username.clone());
            if let Some(pin) = &user.username_key {
                node = node.with_attr("pin", pin.clone());
            }
            if let Some(lid) = &user.lid {
                node = node.with_attr("lid", lid.clone());
            }
            return Some(node);
        }
        if let Some(user_type) = &user.user_type {
            return Some(BinaryNode::new("contact").with_attr("type", user_type.clone()));
        }
        Some(BinaryNode::new("contact"))
    }

    fn parse(&self, node: &BinaryNode) -> Result<Option<Value>> {
        if node.tag != "contact" {
            return Ok(Some(Value::Bool(false)));
        }
        assert_node_error_free(node)?;
        Ok(Some(Value::Bool(node.attr("type") == Some("in"))))
    }
}

pub struct USyncStatusProtocol;

impl USyncProtocol for USyncStatusProtocol {
    fn name(&self) -> &'static str {
        "status"
    }

    fn get_query_element(&self) -> BinaryNode {
        BinaryNode::new("status")
    }

    fn get_user_element(&self, _user: &USyncUser) -> Option<BinaryNode> {
        None
    }

    fn parse(&self, node: &BinaryNode) -> Result<Option<Value>> {
        if node.tag != "status" {
            return Ok(None);
        }
        assert_node_error_free(node)?;
        let raw_status = match &node.content {
            Some(BinaryNodeContent::String(s)) => Some(s.clone()),
            Some(BinaryNodeContent::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        };
        let status = match raw_status {
            Some(s) if !s.is_empty() => Value::String(s),
            _ if node.attr("code") == Some("401") => Value::String(String::new()),
            _ => Value::Null,
        };
        let set_at = node
            .attr("t")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(Some(json!({
            "status": status,
            "setAt": set_at,
        })))
    }
}

pub struct USyncDisappearingModeProtocol;

impl USyncProtocol for USyncDisappearingModeProtocol {
    fn name(&self) -> &'static str {
        "disappearing_mode"
    }

    fn get_query_element(&self) -> BinaryNode {
        BinaryNode::new("disappearing_mode")
    }

    fn get_user_element(&self, _user: &USyncUser) -> Option<BinaryNode> {
        None
    }

    fn parse(&self, node: &BinaryNode) -> Result<Option<Value>> {
        if node.tag != "disappearing_mode" {
            return Ok(None);
        }
        assert_node_error_free(node)?;
        let duration = node
            .attr("duration")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let set_at = node
            .attr("t")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(Some(json!({
            "duration": duration,
            "setAt": set_at,
        })))
    }
}

pub struct USyncBotProfileProtocol;

impl USyncProtocol for USyncBotProfileProtocol {
    fn name(&self) -> &'static str {
        "bot"
    }

    fn get_query_element(&self) -> BinaryNode {
        BinaryNode::new("bot").with_children(vec![BinaryNode::new("profile").with_attr("v", "1")])
    }

    fn get_user_element(&self, user: &USyncUser) -> Option<BinaryNode> {
        let mut node = BinaryNode::new("profile");
        if let Some(pid) = &user.persona_id {
            node = node.with_attr("persona_id", pid.clone());
        }
        Some(BinaryNode::new("bot").with_children(vec![node]))
    }

    fn parse(&self, node: &BinaryNode) -> Result<Option<Value>> {
        let Some(profile) = get_binary_node_child(node, "profile") else {
            return Ok(None);
        };
        let commands_node = get_binary_node_child(profile, "commands");
        let prompts_node = get_binary_node_child(profile, "prompts");

        let commands: Vec<Value> = commands_node
            .map(|cn| {
                get_binary_node_children(cn, "command")
                    .into_iter()
                    .map(|c| {
                        json!({
                            "name": get_binary_node_child_string(c, "name"),
                            "description": get_binary_node_child_string(c, "description"),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let prompts: Vec<String> = prompts_node
            .map(|pn| {
                get_binary_node_children(pn, "prompt")
                    .into_iter()
                    .map(|p| {
                        format!(
                            "{} {}",
                            get_binary_node_child_string(p, "emoji").unwrap_or_default(),
                            get_binary_node_child_string(p, "text").unwrap_or_default()
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(Some(json!({
            "isDefault": get_binary_node_child(profile, "default").is_some(),
            "jid": node.attr("jid"),
            "name": get_binary_node_child_string(profile, "name"),
            "attributes": get_binary_node_child_string(profile, "attributes"),
            "description": get_binary_node_child_string(profile, "description"),
            "category": get_binary_node_child_string(profile, "category"),
            "personaId": profile.attr("persona_id"),
            "commandsDescription": commands_node.and_then(|cn| get_binary_node_child_string(cn, "description")),
            "commands": commands,
            "prompts": prompts,
        })))
    }
}

pub struct USyncLidProtocol;

impl USyncProtocol for USyncLidProtocol {
    fn name(&self) -> &'static str {
        "lid"
    }

    fn get_query_element(&self) -> BinaryNode {
        BinaryNode::new("lid")
    }

    fn get_user_element(&self, user: &USyncUser) -> Option<BinaryNode> {
        user.lid
            .as_ref()
            .map(|lid| BinaryNode::new("lid").with_attr("jid", lid.clone()))
    }

    fn parse(&self, node: &BinaryNode) -> Result<Option<Value>> {
        if node.tag != "lid" || get_binary_node_child(node, "error").is_some() {
            return Ok(None);
        }
        Ok(node.attr("val").map(|v| Value::String(v.to_string())))
    }
}

pub struct USyncUsernameProtocol;

impl USyncProtocol for USyncUsernameProtocol {
    fn name(&self) -> &'static str {
        "username"
    }

    fn get_query_element(&self) -> BinaryNode {
        BinaryNode::new("username")
    }

    fn get_user_element(&self, _user: &USyncUser) -> Option<BinaryNode> {
        None
    }

    fn parse(&self, node: &BinaryNode) -> Result<Option<Value>> {
        if node.tag != "username" {
            return Ok(None);
        }
        assert_node_error_free(node)?;
        match &node.content {
            Some(BinaryNodeContent::Bytes(b)) => {
                let s = String::from_utf8_lossy(b).into_owned();
                Ok(if s.is_empty() {
                    None
                } else {
                    Some(Value::String(s))
                })
            }
            Some(BinaryNodeContent::String(s)) => Ok(if s.is_empty() {
                None
            } else {
                Some(Value::String(s.clone()))
            }),
            _ => Ok(None),
        }
    }
}
