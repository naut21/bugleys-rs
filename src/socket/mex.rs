use crate::error::{BugleysError, Result};
use crate::wa_binary::{get_binary_node_child, BinaryNode, BinaryNodeContent, S_WHATSAPP_NET};
use serde_json::{json, Value};

/// Builds a `w:mex` GraphQL IQ query node matching `wMexQuery` in `lib/Socket/mex.js`.
pub fn build_w_mex_query(variables: &Value, query_id: &str, tag: &str) -> Result<BinaryNode> {
    let payload = serde_json::to_vec(&json!({ "variables": variables }))?;
    Ok(BinaryNode::new("iq")
        .with_attr("id", tag)
        .with_attr("type", "get")
        .with_attr("to", S_WHATSAPP_NET)
        .with_attr("xmlns", "w:mex")
        .with_children(vec![BinaryNode::new("query")
            .with_attr("query_id", query_id)
            .with_bytes(payload)]))
}

/// Parses a `w:mex` JSON or self-describing Argo reply stanza, throwing a `Boom` error on GraphQL or structural failures.
pub fn parse_w_mex_result(result: &BinaryNode, data_path: Option<&str>) -> Result<Value> {
    if let Some(child) = get_binary_node_child(result, "result") {
        let bytes = match &child.content {
            Some(BinaryNodeContent::Bytes(b)) => b.as_slice(),
            Some(BinaryNodeContent::String(s)) => s.as_bytes(),
            _ => {
                return Err(BugleysError::boom(
                    400,
                    "Unexpected empty MEX result content",
                ));
            }
        };
        let data: Value =
            if child.attr("format") == Some("argo") || super::is_binary_argo_payload(bytes) {
                if !matches!(child.content, Some(BinaryNodeContent::Bytes(_))) {
                    return Err(BugleysError::boom(502, "Expected binary Argo reply"));
                }
                let decoded = super::decode_mex_argo(bytes)
                    .map_err(|e| BugleysError::boom(502, format!("Invalid Argo reply: {e}")))?;
                if !decoded.has_envelope || !decoded.header.self_describing {
                    return Err(BugleysError::boom(
                        502,
                        "Missing self-describing Argo envelope",
                    ));
                }
                json!({"data":decoded.data,"errors":decoded.errors})
            } else {
                serde_json::from_slice(bytes)?
            };
        if let Some(errors) = data.get("errors").and_then(Value::as_array) {
            if !errors.is_empty() {
                let messages = errors
                    .iter()
                    .map(|e| {
                        e.get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("Unknown error")
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let code = errors[0]
                    .get("extensions")
                    .and_then(|ex| ex.get("error_code"))
                    .and_then(Value::as_u64)
                    .unwrap_or(400) as u16;
                return Err(BugleysError::boom(
                    code,
                    format!("GraphQL server error: {messages}"),
                ));
            }
        }
        let response = match data_path {
            Some(path) => data.get("data").and_then(|d| d.get(path)),
            None => data.get("data"),
        };
        if let Some(val) = response {
            return Ok(val.clone());
        }
    }
    let action = data_path
        .map(|p| p.strip_prefix("xwa2_").unwrap_or(p).replace('_', " "))
        .unwrap_or_default();
    Err(BugleysError::boom(
        400,
        format!("Failed to {action}, unexpected response structure."),
    ))
}
