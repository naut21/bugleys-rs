use crate::error::{BugleysError, Result};
use crate::wa_binary::types::{BinaryNode, BinaryNodeContent};
use std::collections::HashMap;

pub fn get_binary_node_children<'a>(node: &'a BinaryNode, child_tag: &str) -> Vec<&'a BinaryNode> {
    match &node.content {
        Some(BinaryNodeContent::Nodes(children)) => {
            children.iter().filter(|c| c.tag == child_tag).collect()
        }
        _ => Vec::new(),
    }
}

pub fn get_binary_node_child<'a>(node: &'a BinaryNode, child_tag: &str) -> Option<&'a BinaryNode> {
    match &node.content {
        Some(BinaryNodeContent::Nodes(children)) => children.iter().find(|c| c.tag == child_tag),
        _ => None,
    }
}

pub fn get_all_binary_node_children(node: &BinaryNode) -> &[BinaryNode] {
    match &node.content {
        Some(BinaryNodeContent::Nodes(children)) => children.as_slice(),
        _ => &[],
    }
}

pub fn get_binary_node_child_buffer<'a>(node: &'a BinaryNode, child_tag: &str) -> Option<&'a [u8]> {
    let child = get_binary_node_child(node, child_tag)?;
    match &child.content {
        Some(BinaryNodeContent::Bytes(bytes)) => Some(bytes.as_slice()),
        _ => None,
    }
}

pub fn get_binary_node_child_string(node: &BinaryNode, child_tag: &str) -> Option<String> {
    let child = get_binary_node_child(node, child_tag)?;
    match &child.content {
        Some(BinaryNodeContent::Bytes(bytes)) => Some(String::from_utf8_lossy(bytes).into_owned()),
        Some(BinaryNodeContent::String(s)) => Some(s.clone()),
        _ => None,
    }
}

pub fn get_binary_node_child_uint(
    node: &BinaryNode,
    child_tag: &str,
    length: usize,
) -> Option<u64> {
    let buf = get_binary_node_child_buffer(node, child_tag)?;
    if buf.len() < length {
        return None;
    }
    let mut val = 0u64;
    for b in &buf[..length] {
        val = (val << 8) | u64::from(*b);
    }
    Some(val)
}

pub fn assert_node_error_free(node: &BinaryNode) -> Result<()> {
    if let Some(err_node) = get_binary_node_child(node, "error") {
        let text = err_node
            .attrs
            .get("text")
            .cloned()
            .unwrap_or_else(|| "Unknown error".to_string());
        let code = err_node
            .attrs
            .get("code")
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(500);
        return Err(BugleysError::boom(code, text));
    }
    Ok(())
}

pub fn reduce_binary_node_to_dictionary(node: &BinaryNode, tag: &str) -> HashMap<String, String> {
    let mut dict = HashMap::new();
    for child in get_binary_node_children(node, tag) {
        let key = child
            .attrs
            .get("name")
            .or_else(|| child.attrs.get("config_code"));
        let val = child
            .attrs
            .get("value")
            .or_else(|| child.attrs.get("config_value"));
        if let (Some(k), Some(v)) = (key, val) {
            dict.insert(k.clone(), v.clone());
        }
    }
    dict
}

pub fn binary_node_to_string(node: &BinaryNode, indent: usize) -> String {
    let tabs = "\t".repeat(indent);
    let attrs_str = node
        .attrs
        .iter()
        .map(|(k, v)| format!("{k}='{v}'"))
        .collect::<Vec<_>>()
        .join(" ");
    let open = if attrs_str.is_empty() {
        format!("<{}", node.tag)
    } else {
        format!("<{} {attrs_str}", node.tag)
    };
    let children_str = match &node.content {
        None => String::new(),
        Some(BinaryNodeContent::String(s)) => format!("{}\t{s}", tabs),
        Some(BinaryNodeContent::Bytes(b)) => format!("{}\t{}", tabs, hex::encode(b)),
        Some(BinaryNodeContent::Nodes(nodes)) => nodes
            .iter()
            .map(|n| format!("{}\t{}", tabs, binary_node_to_string(n, indent + 1)))
            .collect::<Vec<_>>()
            .join("\n"),
    };
    if children_str.is_empty() {
        format!("{open}/>")
    } else {
        format!("{open}>\n{children_str}\n{tabs}</{}>", node.tag)
    }
}
