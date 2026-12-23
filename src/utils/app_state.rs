use crate::error::Result;
use crate::utils::chat_utils::{
    expand_app_state_keys, generate_content_mac, generate_patch_mac, generate_snapshot_mac,
};
use crate::utils::crypto::{aes_decrypt, aes_encrypt};
use crate::utils::lt_hash::LtHashAntiTampering;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SyncOperation {
    Set = 0,
    Remove = 1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStateMutation {
    pub operation: SyncOperation,
    pub index: Vec<u8>,
    pub value_plaintext: Vec<u8>,
    pub key_id: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncodedMutation {
    pub operation: SyncOperation,
    pub index_mac: Vec<u8>,
    pub value_blob: Vec<u8>,
    pub value_mac: Vec<u8>,
    pub key_id: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncodedAppStatePatch {
    pub version: u64,
    pub collection_name: String,
    pub mutations: Vec<EncodedMutation>,
    pub lt_hash: Vec<u8>,
    pub snapshot_mac: Vec<u8>,
    pub patch_mac: Vec<u8>,
}

/// Encodes a batch of AppState sync mutations into an authenticated patch with updated LT Hash.
pub fn encode_app_state_patch(
    collection_name: &str,
    version: u64,
    initial_lt_hash: &[u8],
    key_data: &[u8],
    mutations: &[AppStateMutation],
) -> Result<EncodedAppStatePatch> {
    let keys = expand_app_state_keys(key_data)?;
    let lth = LtHashAntiTampering::anti_tampering();
    let mut added_macs = Vec::new();
    let mut removed_macs = Vec::new();
    let mut encoded = Vec::with_capacity(mutations.len());
    let mut value_macs = Vec::with_capacity(mutations.len());

    for m in mutations {
        let index_mac = crate::utils::crypto::hmac_sign(&m.index, &keys.index_key);
        let enc_val = aes_encrypt(&m.value_plaintext, &keys.value_encryption_key)?;
        let value_mac = generate_content_mac(
            m.operation as u8 + 1,
            &enc_val,
            &m.key_id,
            &keys.value_mac_key,
        );
        let mut value_blob = Vec::with_capacity(enc_val.len() + value_mac.len());
        value_blob.extend_from_slice(&enc_val);
        value_blob.extend_from_slice(&value_mac);

        match m.operation {
            SyncOperation::Set => added_macs.push(value_mac.clone()),
            SyncOperation::Remove => removed_macs.push(value_mac.clone()),
        }
        value_macs.push(value_mac.clone());
        encoded.push(EncodedMutation {
            operation: m.operation,
            index_mac,
            value_blob,
            value_mac,
            key_id: m.key_id.clone(),
        });
    }

    let lt_hash = lth.add_then_subtract(initial_lt_hash, &added_macs, &removed_macs)?;
    let snapshot_mac =
        generate_snapshot_mac(&lt_hash, version, collection_name, &keys.snapshot_mac_key);
    let patch_mac = generate_patch_mac(
        &snapshot_mac,
        &value_macs,
        version,
        collection_name,
        &keys.patch_mac_key,
    );

    Ok(EncodedAppStatePatch {
        version,
        collection_name: collection_name.to_string(),
        mutations: encoded,
        lt_hash,
        snapshot_mac,
        patch_mac,
    })
}

/// Verifies the content MAC and decrypts an encoded AppState mutation value blob.
pub fn decode_mutation_value(mutation: &EncodedMutation, key_data: &[u8]) -> Result<Vec<u8>> {
    let keys = expand_app_state_keys(key_data)?;
    if mutation.value_blob.len() < 32 {
        return Err(crate::error::BugleysError::Crypto(
            "mutation value_blob too short".to_string(),
        ));
    }
    let (enc_val, mac) = mutation.value_blob.split_at(mutation.value_blob.len() - 32);
    let expected = generate_content_mac(
        mutation.operation as u8 + 1,
        enc_val,
        &mutation.key_id,
        &keys.value_mac_key,
    );
    if expected != mac {
        return Err(crate::error::BugleysError::Crypto(
            "AppState mutation MAC mismatch".to_string(),
        ));
    }
    aes_decrypt(enc_val, &keys.value_encryption_key)
}
