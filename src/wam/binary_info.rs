use indexmap_fallback::Map;
use serde::{Deserialize, Serialize};

mod indexmap_fallback {
    pub type Map<K, V> = std::collections::BTreeMap<K, V>;
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WamValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
}

impl From<bool> for WamValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<i64> for WamValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<i32> for WamValue {
    fn from(v: i32) -> Self {
        Self::Int(i64::from(v))
    }
}

impl From<f64> for WamValue {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}

impl From<String> for WamValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<&str> for WamValue {
    fn from(v: &str) -> Self {
        Self::String(v.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WamEventPayload {
    pub props: Map<String, WamValue>,
    pub globals: Map<String, WamValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WamEventEntry {
    pub name: String,
    pub payload: WamEventPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryInfo {
    pub protocol_version: u8,
    pub sequence: u16,
    pub events: Vec<WamEventEntry>,
}

impl Default for BinaryInfo {
    fn default() -> Self {
        Self {
            protocol_version: 5,
            sequence: 0,
            events: Vec::new(),
        }
    }
}

impl BinaryInfo {
    pub fn new(protocol_version: u8, sequence: u16) -> Self {
        Self {
            protocol_version,
            sequence,
            events: Vec::new(),
        }
    }

    pub fn push_event(&mut self, event: WamEventEntry) {
        self.events.push(event);
    }
}
