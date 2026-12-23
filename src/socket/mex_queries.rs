use once_cell::sync::Lazy;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize)]
pub struct MexOperationDef {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub roots: Vec<String>,
    #[serde(default)]
    pub variables: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawMexCatalog {
    operations: HashMap<String, MexOperationDef>,
}

/// Complete catalog of WhatsApp Web MEX GraphQL operations loaded from `assets/mex_queries.json`
/// (extracted from `protococktail@3.1058448691.0`).
pub static MEX_OPERATIONS: Lazy<HashMap<String, MexOperationDef>> = Lazy::new(|| {
    let raw: RawMexCatalog = serde_json::from_str(include_str!("../../assets/mex_queries.json"))
        .expect("valid embedded mex_queries.json");
    raw.operations
});

/// Returns the numeric query ID string for a named WhatsApp Web MEX operation.
pub fn get_mex_query_id(operation_name: &str) -> Option<&'static str> {
    MEX_OPERATIONS.get(operation_name).map(|op| op.id.as_str())
}
