use once_cell::sync::Lazy;
use serde::Deserialize;
use std::collections::HashMap;

pub mod tags {
    pub const LIST_EMPTY: u8 = 0;
    pub const DICTIONARY_0: u8 = 236;
    pub const DICTIONARY_1: u8 = 237;
    pub const DICTIONARY_2: u8 = 238;
    pub const DICTIONARY_3: u8 = 239;
    pub const INTEROP_JID: u8 = 245;
    pub const FB_JID: u8 = 246;
    pub const AD_JID: u8 = 247;
    pub const LIST_8: u8 = 248;
    pub const LIST_16: u8 = 249;
    pub const JID_PAIR: u8 = 250;
    pub const HEX_8: u8 = 251;
    pub const BINARY_8: u8 = 252;
    pub const BINARY_20: u8 = 253;
    pub const BINARY_32: u8 = 254;
    pub const NIBBLE_8: u8 = 255;
    pub const PACKED_MAX: usize = 127;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenIndex {
    pub dict: Option<u8>,
    pub index: u8,
}

#[derive(Debug, Deserialize)]
struct RawWapDict {
    #[serde(rename = "dictVersion")]
    dict_version: u8,
    #[serde(rename = "singleByteTokens")]
    single_byte_tokens: Vec<String>,
    #[serde(rename = "doubleByteTokens")]
    double_byte_tokens: Vec<Vec<String>>,
}

/// Complete WhatsApp Web `WAWapDict` loaded verbatim from `assets/wa_wap_dict.json`
/// (extracted from `protococktail@3.1058448691.0`).
pub struct WapDict {
    pub dict_version: u8,
    /// Index 0 is `LIST_EMPTY` (`""`), so dictionary token `i` is byte `i + 1`.
    pub single_byte_tokens: Vec<String>,
    pub double_byte_tokens: Vec<Vec<String>>,
    pub token_map: HashMap<String, TokenIndex>,
}

pub static WAP_DICT: Lazy<WapDict> = Lazy::new(|| {
    let raw: RawWapDict = serde_json::from_str(include_str!("../../assets/wa_wap_dict.json"))
        .expect("valid embedded wa_wap_dict.json");

    let mut single_byte_tokens = Vec::with_capacity(raw.single_byte_tokens.len() + 1);
    single_byte_tokens.push(String::new());
    single_byte_tokens.extend(raw.single_byte_tokens);

    let mut token_map = HashMap::new();
    for (i, token) in single_byte_tokens.iter().enumerate() {
        if i > 0 && !token.is_empty() && i <= u8::MAX as usize {
            token_map.insert(
                token.clone(),
                TokenIndex {
                    dict: None,
                    index: i as u8,
                },
            );
        }
    }
    for (dict_idx, dict) in raw.double_byte_tokens.iter().enumerate() {
        for (i, token) in dict.iter().enumerate() {
            if !token.is_empty() && i <= u8::MAX as usize {
                token_map.insert(
                    token.clone(),
                    TokenIndex {
                        dict: Some(dict_idx as u8),
                        index: i as u8,
                    },
                );
            }
        }
    }

    WapDict {
        dict_version: raw.dict_version,
        single_byte_tokens,
        double_byte_tokens: raw.double_byte_tokens,
        token_map,
    }
});
