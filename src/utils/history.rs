use crate::error::{BugleysError, Result};
use crate::utils::media_sidecar::decrypt_media_payload;
use flate2::read::ZlibDecoder;
use std::io::Read;

/// Decrypts and zlib-inflates a WhatsApp `md-msg-hist` history sync bundle.
pub fn decrypt_and_inflate_history(encrypted: &[u8], media_key: &[u8]) -> Result<Vec<u8>> {
    let deflated = decrypt_media_payload(encrypted, media_key, "md-msg-hist")?;
    inflate_history_sync(&deflated)
}

/// Zlib-inflates a decrypted history sync buffer.
pub fn inflate_history_sync(deflated: &[u8]) -> Result<Vec<u8>> {
    const LIMIT: u64 = 128 * 1024 * 1024;
    let mut decoder = ZlibDecoder::new(deflated).take(LIMIT + 1);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| BugleysError::Binary(format!("history sync inflate failed: {e}")))?;
    if out.len() as u64 > LIMIT {
        return Err(BugleysError::Binary("History chunk exceeds 128 MiB".into()));
    }
    Ok(out)
}

/// Decrypts a WhatsApp `group-history` bundle (using the `"Group History"` HKDF override).
pub fn decrypt_group_history(encrypted: &[u8], media_key: &[u8]) -> Result<Vec<u8>> {
    decrypt_media_payload(encrypted, media_key, "group-history")
}

use crate::wa_binary::{is_hosted_lid_user, is_hosted_pn_user, is_lid_user, is_pn_user};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryBatch {
    pub chats: Vec<Value>,
    pub messages: Vec<Value>,
    pub contacts: Vec<Value>,
    pub lid_pn_mappings: Vec<(String, String)>,
    pub past_participants: Vec<Value>,
    pub sync_type: u32,
    pub progress: Option<u32>,
    pub chunk_order: Option<u32>,
}

fn array(v: &mut Value, key: &str) -> Vec<Value> {
    match v.get_mut(key).map(Value::take) {
        Some(Value::Array(items)) => items,
        _ => vec![],
    }
}

pub fn decode_history(bytes: &[u8]) -> Result<HistoryBatch> {
    let mut item = crate::proto::schema::decode_json("proto.HistorySync", bytes)?;
    let mut batch = HistoryBatch {
        sync_type: item["syncType"]
            .as_u64()
            .ok_or_else(|| BugleysError::Proto("Missing history sync type".into()))?
            as u32,
        progress: item["progress"].as_u64().map(|n| n as u32),
        chunk_order: item["chunkOrder"].as_u64().map(|n| n as u32),
        past_participants: array(&mut item, "pastParticipants"),
        ..Default::default()
    };
    for pair in array(&mut item, "phoneNumberToLidMappings") {
        if let (Some(lid), Some(pn)) = (pair["lidJid"].as_str(), pair["pnJid"].as_str()) {
            batch.lid_pn_mappings.push((lid.into(), pn.into()));
        }
    }
    if batch.sync_type == 4 {
        for entry in array(&mut item, "pushnames") {
            batch
                .contacts
                .push(json!({"id":entry["id"],"notify":entry["pushname"]}));
        }
    }
    if !matches!(batch.sync_type, 0 | 2 | 3 | 6 | 9) {
        return Ok(batch);
    }
    for mut chat in array(&mut item, "conversations") {
        let entries = array(&mut chat, "messages");
        let Some(id) = chat["id"].as_str() else {
            continue;
        };
        let name = ["displayName", "name", "username"]
            .into_iter()
            .find_map(|k| chat[k].as_str().filter(|s| !s.is_empty()));
        let lid = chat["lidJid"]
            .as_str()
            .or_else(|| chat["accountLid"].as_str());
        let pn = chat["pnJid"].as_str();
        batch.contacts.push(
            json!({"id":id,"name":name,"username":chat["username"],"lid":lid,"phoneNumber":pn}),
        );
        if is_lid_user(id) || is_hosted_lid_user(id) {
            let fallback = || {
                entries
                    .iter()
                    .filter(|e| e["message"]["key"]["fromMe"] == true)
                    .find_map(|e| {
                        e["message"]["userReceipt"][0]["userJid"]
                            .as_str()
                            .filter(|j| is_pn_user(j) || is_hosted_pn_user(j))
                    })
            };
            if let Some(pn) = pn.or_else(fallback) {
                batch.lid_pn_mappings.push((id.into(), pn.into()));
            }
        } else if is_pn_user(id) || is_hosted_pn_user(id) {
            if let Some(lid) = lid {
                batch.lid_pn_mappings.push((lid.into(), id.into()));
            }
        }
        for mut entry in entries {
            let Some(message) = entry.get_mut("message").map(Value::take) else {
                continue;
            };
            if chat["messages"].is_null() {
                chat["messages"] = json!([{"message":message}]);
            }
            if message["key"]["fromMe"] != true && chat["lastMessageRecvTimestamp"].is_null() {
                chat["lastMessageRecvTimestamp"] = message["messageTimestamp"].clone();
            }
            batch.messages.push(message);
        }
        batch.chats.push(chat);
    }
    Ok(batch)
}

pub async fn process_history_notification(notification: Value) -> Result<HistoryBatch> {
    let decode = |key: &str| {
        STANDARD
            .decode(notification[key].as_str().unwrap_or_default())
            .map_err(|_| BugleysError::Proto(format!("Bad history {key}")))
    };
    let compressed = if notification["initialHistBootstrapInlinePayload"].is_string() {
        decode("initialHistBootstrapInlinePayload")?
    } else {
        let path = notification["directPath"]
            .as_str()
            .filter(|s| s.starts_with('/') && !s.starts_with("//"))
            .ok_or_else(|| BugleysError::Proto("Missing history path".into()))?;
        let key = decode("mediaKey")?;
        if key.len() != 32 {
            return Err(BugleysError::Proto("Bad history key length".into()));
        }
        let data =
            super::messages_media::download_and_decrypt_media(path, &key, "md-msg-hist").await?;
        if notification.get("fileSha256").is_some()
            && decode("fileSha256")? != super::crypto::sha256(&data)
        {
            return Err(BugleysError::Proto("History checksum mismatch".into()));
        }
        data
    };
    tokio::task::spawn_blocking(move || decode_history(&inflate_history_sync(&compressed)?))
        .await
        .map_err(|e| BugleysError::Binary(e.to_string()))?
}
