use once_cell::sync::Lazy;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

pub const FLAG_BYTE: u8 = 8;
pub const FLAG_GLOBAL: u8 = 0;
pub const FLAG_EVENT: u8 = 1;
pub const FLAG_FIELD: u8 = 2;
pub const FLAG_EXTENDED: u8 = 4;

#[derive(Debug, Clone)]
pub struct WamEventDef {
    pub name: String,
    pub id: u16,
    pub weight: i64,
    pub props: HashMap<String, u16>,
    pub wam_channel: String,
}

#[derive(Debug, Clone)]
pub struct WamGlobalDef {
    pub name: String,
    pub id: u16,
}

#[derive(Debug, Deserialize)]
struct RawConstants {
    #[serde(rename = "WEB_EVENTS")]
    web_events: Vec<RawEvent>,
    #[serde(rename = "WEB_GLOBALS")]
    web_globals: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct RawEvent {
    name: String,
    id: u16,
    weight: Option<i64>,
    props: HashMap<String, Value>,
    #[serde(rename = "wamChannel")]
    wam_channel: Option<String>,
}

pub struct WamConstants {
    pub events: HashMap<String, WamEventDef>,
    pub globals: HashMap<String, WamGlobalDef>,
    pub event_count: usize,
    pub global_count: usize,
}

pub static WAM_CONSTANTS: Lazy<WamConstants> = Lazy::new(|| {
    let raw: RawConstants = serde_json::from_str(include_str!("../../assets/wam_constants.json"))
        .expect("valid embedded wam_constants.json");

    let mut events = HashMap::with_capacity(raw.web_events.len());
    for ev in raw.web_events {
        let mut props = HashMap::with_capacity(ev.props.len());
        for (k, v) in ev.props {
            if let Some(id) = v.get(0).and_then(Value::as_u64) {
                props.insert(k, id as u16);
            }
        }
        let name = ev.name.clone();
        events.insert(
            name,
            WamEventDef {
                name: ev.name,
                id: ev.id,
                weight: ev.weight.unwrap_or(1),
                props,
                wam_channel: ev.wam_channel.unwrap_or_else(|| "regular".to_string()),
            },
        );
    }

    let mut globals = HashMap::with_capacity(raw.web_globals.len());
    for g in raw.web_globals {
        if let (Some(name), Some(id)) = (
            g.get("name").and_then(Value::as_str),
            g.get("id").and_then(Value::as_u64),
        ) {
            globals.insert(
                name.to_string(),
                WamGlobalDef {
                    name: name.to_string(),
                    id: id as u16,
                },
            );
        }
    }

    let event_count = events.len();
    let global_count = globals.len();
    WamConstants {
        events,
        globals,
        event_count,
        global_count,
    }
});
