use crate::error::Result;
use crate::wa_binary::{
    get_all_binary_node_children, get_binary_node_child, BinaryNode, S_WHATSAPP_NET,
};
use crate::wa_usync::protocols::{
    USyncBotProfileProtocol, USyncContactProtocol, USyncDeviceProtocol,
    USyncDisappearingModeProtocol, USyncLidProtocol, USyncProtocol, USyncStatusProtocol,
    USyncUsernameProtocol,
};
use crate::wa_usync::user::USyncUser;
use serde_json::{Map, Value};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct USyncProtocolError {
    pub code: i64,
    pub text: Option<String>,
    pub backoff: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct USyncQueryResult {
    pub list: Vec<Map<String, Value>>,
    pub side_list: Vec<Map<String, Value>>,
    pub errors: HashMap<String, USyncProtocolError>,
    pub refresh: HashMap<String, u64>,
}

pub struct USyncQuery {
    pub protocols: Vec<Box<dyn USyncProtocol>>,
    pub users: Vec<USyncUser>,
    pub context: String,
    pub mode: String,
}

impl Default for USyncQuery {
    fn default() -> Self {
        Self::new()
    }
}

impl USyncQuery {
    pub fn new() -> Self {
        Self {
            protocols: Vec::new(),
            users: Vec::new(),
            context: "interactive".to_string(),
            mode: "query".to_string(),
        }
    }

    pub fn with_mode(mut self, mode: impl Into<String>) -> Self {
        self.mode = mode.into();
        self
    }

    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        self.context = context.into();
        self
    }

    pub fn with_user(mut self, user: USyncUser) -> Self {
        self.users.push(user);
        self
    }

    pub fn with_device_protocol(mut self) -> Self {
        self.protocols.push(Box::new(USyncDeviceProtocol));
        self
    }

    pub fn with_contact_protocol(mut self, addressing_mode: Option<String>) -> Self {
        self.protocols
            .push(Box::new(USyncContactProtocol::new(addressing_mode)));
        self
    }

    pub fn with_status_protocol(mut self) -> Self {
        self.protocols.push(Box::new(USyncStatusProtocol));
        self
    }

    pub fn with_disappearing_mode_protocol(mut self) -> Self {
        self.protocols.push(Box::new(USyncDisappearingModeProtocol));
        self
    }

    pub fn with_bot_profile_protocol(mut self) -> Self {
        self.protocols.push(Box::new(USyncBotProfileProtocol));
        self
    }

    pub fn with_lid_protocol(mut self) -> Self {
        self.protocols.push(Box::new(USyncLidProtocol));
        self
    }

    pub fn with_username_protocol(mut self) -> Self {
        self.protocols.push(Box::new(USyncUsernameProtocol));
        self
    }

    /// Builds the IQ stanza node for sending this USync query.
    pub fn to_iq_node(&self, tag: &str) -> BinaryNode {
        let query_node = BinaryNode::new("query").with_children(
            self.protocols
                .iter()
                .map(|p| p.get_query_element())
                .collect(),
        );
        let user_nodes: Vec<BinaryNode> = self
            .users
            .iter()
            .map(|u| {
                let mut node = BinaryNode::new("user");
                if let Some(id) = &u.id {
                    node = node.with_attr("jid", id.clone());
                }
                let children: Vec<BinaryNode> = self
                    .protocols
                    .iter()
                    .filter_map(|p| p.get_user_element(u))
                    .collect();
                if !children.is_empty() {
                    node = node.with_children(children);
                }
                node
            })
            .collect();
        let list_node = BinaryNode::new("list").with_children(user_nodes);
        let usync_node = BinaryNode::new("usync")
            .with_attr("context", self.context.clone())
            .with_attr("mode", self.mode.clone())
            .with_attr("sid", tag.to_string())
            .with_attr("last", "true")
            .with_attr("index", "0")
            .with_children(vec![query_node, list_node]);

        BinaryNode::new("iq")
            .with_attr("to", S_WHATSAPP_NET)
            .with_attr("xmlns", "usync")
            .with_attr("type", "get")
            .with_attr("id", tag.to_string())
            .with_children(vec![usync_node])
    }

    pub fn parse_usync_query_result(
        &self,
        result: &BinaryNode,
    ) -> Result<Option<USyncQueryResult>> {
        if result.attr("type") != Some("result") {
            return Ok(None);
        }
        let protocol_map: HashMap<&'static str, &dyn USyncProtocol> = self
            .protocols
            .iter()
            .map(|p| (p.name(), p.as_ref()))
            .collect();

        let mut query_result = USyncQueryResult::default();
        let Some(usync_node) = get_binary_node_child(result, "usync") else {
            return Ok(Some(query_result));
        };

        if let Some(result_node) = get_binary_node_child(usync_node, "result") {
            for protocol in &self.protocols {
                let name = protocol.name();
                if let Some(pnode) = get_binary_node_child(result_node, name) {
                    if let Some(err) = get_binary_node_child(pnode, "error") {
                        let code = err
                            .attr("code")
                            .and_then(|s| s.parse::<i64>().ok())
                            .unwrap_or(0);
                        let text = err.attr("text").map(ToString::to_string);
                        let backoff = err
                            .attr("backoff")
                            .and_then(|s| s.parse::<u64>().ok())
                            .filter(|v| *v > 0);
                        query_result.errors.insert(
                            name.to_string(),
                            USyncProtocolError {
                                code,
                                text,
                                backoff,
                            },
                        );
                    } else if let Some(refresh) = pnode
                        .attr("refresh")
                        .and_then(|s| s.parse::<u64>().ok())
                        .filter(|v| *v > 0)
                    {
                        query_result.refresh.insert(name.to_string(), refresh);
                    }
                }
            }
        }

        if let Some(list_node) = get_binary_node_child(usync_node, "list") {
            for node in get_all_binary_node_children(list_node) {
                let Some(id) = node.attr("jid") else {
                    continue;
                };
                let mut entry = Map::new();
                entry.insert("id".to_string(), Value::String(id.to_string()));
                if let Some(pn) = node.attr("pn_jid") {
                    entry.insert("pn".to_string(), Value::String(pn.to_string()));
                }
                for child in get_all_binary_node_children(node) {
                    if let Some(proto) = protocol_map.get(child.tag.as_str()) {
                        if let Some(val) = proto.parse(child)? {
                            entry.insert(child.tag.clone(), val);
                        }
                    }
                }
                query_result.list.push(entry);
            }
        }

        Ok(Some(query_result))
    }
}
