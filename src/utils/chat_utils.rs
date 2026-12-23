use crate::error::Result;
use crate::utils::crypto::{hkdf, hmac_sign_sha512};
use crate::utils::lt_hash::LT_HASH_SIZE;

#[derive(Debug, Clone)]
pub struct AppStateSyncKeys {
    pub index_key: Vec<u8>,
    pub value_encryption_key: Vec<u8>,
    pub value_mac_key: Vec<u8>,
    pub snapshot_mac_key: Vec<u8>,
    pub patch_mac_key: Vec<u8>,
}

/// Expands a 32-byte app-state sync key into the 5 WhatsApp mutation sub-keys.
pub fn expand_app_state_keys(key_data: &[u8]) -> Result<AppStateSyncKeys> {
    let expanded = hkdf(key_data, 160, &[0u8; 32], b"WhatsApp Mutation Keys")?;
    Ok(AppStateSyncKeys {
        index_key: expanded[..32].to_vec(),
        value_encryption_key: expanded[32..64].to_vec(),
        value_mac_key: expanded[64..96].to_vec(),
        snapshot_mac_key: expanded[96..128].to_vec(),
        patch_mac_key: expanded[128..160].to_vec(),
    })
}

pub fn generate_content_mac(
    operation: u8,
    data: &[u8],
    key_id: &[u8],
    value_mac_key: &[u8],
) -> Vec<u8> {
    let mut key_data = Vec::with_capacity(1 + key_id.len());
    key_data.push(operation);
    key_data.extend_from_slice(key_id);
    let key_len = (key_data.len() as u64).to_be_bytes();

    let mut input = Vec::with_capacity(key_data.len() + data.len() + 8);
    input.extend_from_slice(&key_data);
    input.extend_from_slice(data);
    input.extend_from_slice(&key_len);
    hmac_sign_sha512(&input, value_mac_key)[..32].to_vec()
}

pub fn generate_snapshot_mac(
    lt_hash: &[u8],
    version: u64,
    collection_name: &str,
    snapshot_mac_key: &[u8],
) -> Vec<u8> {
    let mut input = Vec::with_capacity(lt_hash.len() + 8 + collection_name.len());
    input.extend_from_slice(lt_hash);
    input.extend_from_slice(&version.to_be_bytes());
    input.extend_from_slice(collection_name.as_bytes());
    hmac_sign_sha512(&input, snapshot_mac_key)[..32].to_vec()
}

pub fn generate_patch_mac(
    snapshot_mac: &[u8],
    value_macs: &[Vec<u8>],
    version: u64,
    collection_name: &str,
    patch_mac_key: &[u8],
) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(snapshot_mac);
    for m in value_macs {
        input.extend_from_slice(m);
    }
    input.extend_from_slice(&version.to_be_bytes());
    input.extend_from_slice(collection_name.as_bytes());
    hmac_sign_sha512(&input, patch_mac_key)[..32].to_vec()
}

#[derive(Debug, Clone)]
pub struct LtHashState {
    pub version: u64,
    pub hash: Vec<u8>,
    pub index_value_map: std::collections::HashMap<String, Vec<u8>>,
}

pub fn new_lt_hash_state() -> LtHashState {
    LtHashState {
        version: 0,
        hash: vec![0u8; LT_HASH_SIZE],
        index_value_map: std::collections::HashMap::new(),
    }
}
