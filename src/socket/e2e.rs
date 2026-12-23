//! End-to-end encrypted message send/receive helpers bridging `WASocket`, `SignalRepository`,
//! `PreKeyManager`, and `proto::Message`.

use crate::error::{BugleysError, Result};
use crate::proto::{Message, ProtoMessageKey, WebMessageInfo};
use crate::signal::{
    decode_pre_key_whisper_message, decode_sender_key_distribution_wire,
    jid_to_signal_protocol_address, DoubleRatchetSession, SenderKeyName, SignalRepository,
};
use crate::types::AuthenticationCreds;
use crate::utils::crypto::strip_signal_pub_key;
use crate::utils::decode_wa_message::{decode_message_envelope, MessageEncType};
use crate::utils::generics::{unpad_random_max_16, write_random_pad_max_16};
use crate::utils::pre_key_manager::PreKeyManager;
use crate::wa_binary::{jid_decode, BinaryNode};
use tokio::sync::Mutex;

/// Encrypts a [`Message`] for a single 1:1 target device JID using an established Signal session.
/// Returns `(enc_type, wire_bytes)` where `enc_type` is `"pkmsg"` or `"msg"`.
pub async fn encrypt_message_for_device(
    signal_repo: &SignalRepository,
    creds: &AuthenticationCreds,
    target_device_jid: &str,
    message: &Message,
) -> Result<(&'static str, Vec<u8>)> {
    let addr = jid_to_signal_protocol_address(target_device_jid);
    let padded = write_random_pad_max_16(&message.encode());
    let mut store = signal_repo.session_store.lock().await;
    let session = store
        .get_mut(&addr)
        .ok_or_else(|| BugleysError::Signal(format!("no session record for {addr}")))?;
    session.encrypt_wire(
        &padded,
        &creds.signed_identity_key.public,
        creds.registration_id,
    )
}

/// Decrypts an incoming `<message>` stanza's `<enc>` payloads into a [`WebMessageInfo`],
/// automatically initializing incoming `pkmsg` sessions and ingesting any `SenderKeyDistributionMessage`.
pub async fn decrypt_incoming_message_stanza(
    stanza: &BinaryNode,
    creds: &AuthenticationCreds,
    signal_repo: &SignalRepository,
    pre_keys: &Mutex<PreKeyManager>,
) -> Result<Option<WebMessageInfo>> {
    let me_id = creds
        .me
        .as_ref()
        .map(|m| m.id.as_str())
        .unwrap_or("");
    let me_lid = creds.me.as_ref().and_then(|m| m.lid.as_deref());
    let Some(env) = decode_message_envelope(stanza, me_id, me_lid) else {
        return Ok(None);
    };
    if env.enc_payloads.is_empty() {
        return Ok(None);
    }

    if let Some(alt) = &env.addressing.sender_alt {
        if crate::wa_binary::is_lid_user(&env.author) && !crate::wa_binary::is_lid_user(alt) {
            signal_repo
                .lid_mapping
                .store_lid_pn_mappings(&[(env.author.clone(), alt.clone())]);
        } else if !crate::wa_binary::is_lid_user(&env.author) && crate::wa_binary::is_lid_user(alt)
        {
            signal_repo
                .lid_mapping
                .store_lid_pn_mappings(&[(alt.clone(), env.author.clone())]);
        }
    }

    let sender_addr = jid_to_signal_protocol_address(&env.author);
    let mut decoded_message: Option<Message> = None;

    for enc in &env.enc_payloads {
        let plain_padded = match &enc.enc_type {
            MessageEncType::PkMsg => {
                let pk = decode_pre_key_whisper_message(&enc.payload)?;
                let remote_ident = strip_signal_pub_key(&pk.identity_key)?;
                let remote_base = strip_signal_pub_key(&pk.base_key)?;
                let one_time_pk = if let Some(pk_id) = pk.pre_key_id {
                    pre_keys.lock().await.take_pre_key(pk_id)
                } else {
                    None
                };
                let mut session = DoubleRatchetSession::init_incoming(
                    &creds.signed_identity_key,
                    &creds.signed_pre_key.key_pair,
                    one_time_pk.as_ref(),
                    &remote_ident,
                    &remote_base,
                )?;
                let pt = session.decrypt_whisper_wire(&pk.message, &creds.signed_identity_key.public)?;
                signal_repo
                    .session_store
                    .lock()
                    .await
                    .insert(sender_addr.clone(), session);
                pt
            }
            MessageEncType::Msg => {
                let mut store = signal_repo.session_store.lock().await;
                store.decrypt_whisper_wire_with_fallback(
                    &sender_addr,
                    &enc.payload,
                    &creds.signed_identity_key.public,
                )?
            }
            MessageEncType::SkMsg => {
                let decoded_sender = jid_decode(&env.author);
                let sender_user = decoded_sender
                    .as_ref()
                    .map(|d| d.user.as_str())
                    .unwrap_or(&env.author);
                let sender_device = decoded_sender
                    .as_ref()
                    .and_then(|d| d.device)
                    .unwrap_or(0) as u32;
                let name = SenderKeyName::new(&env.chat_id, sender_user, sender_device);
                signal_repo
                    .group_store
                    .lock()
                    .await
                    .decrypt_wire(&name, &enc.payload)?
            }
            MessageEncType::Plaintext => enc.payload.clone(),
            MessageEncType::Unknown(_) => continue,
        };

        let raw_proto = match &enc.enc_type {
            MessageEncType::Plaintext => plain_padded,
            _ => unpad_random_max_16(&plain_padded)?,
        };
        let msg = Message::decode(&raw_proto)?;

        // Ingest any SenderKeyDistributionMessage so subsequent skmsg payloads can be decrypted
        if let Some(skdm) = &msg.sender_key_distribution_message {
            if let (Some(group_id), Some(axolotl_bytes)) =
                (&skdm.group_id, &skdm.axolotl_sender_key_distribution_message)
            {
                if let Ok(dist) = decode_sender_key_distribution_wire(axolotl_bytes) {
                    let decoded_sender = jid_decode(&env.author);
                    let sender_user = decoded_sender
                        .as_ref()
                        .map(|d| d.user.as_str())
                        .unwrap_or(&env.author);
                    let sender_device = decoded_sender
                        .as_ref()
                        .and_then(|d| d.device)
                        .unwrap_or(0) as u32;
                    let name = SenderKeyName::new(group_id, sender_user, sender_device);
                    signal_repo
                        .group_store
                        .lock()
                        .await
                        .process_distribution(&name, &dist);
                }
            }
        }

        // Prefer content payloads over standalone SKDM-only payloads in the same stanza
        let is_skdm_only = msg.sender_key_distribution_message.is_some()
            && msg.wire_extensions.is_empty()
            && msg.conversation.is_none()
            && msg.extended_text_message.is_none()
            && msg.image_message.is_none()
            && msg.video_message.is_none()
            && msg.audio_message.is_none()
            && msg.document_message.is_none()
            && msg.reaction_message.is_none()
            && msg.protocol_message.is_none()
            && msg.device_sent_message.is_none()
            && msg.ephemeral_message.is_none()
            && msg.view_once_message.is_none()
            && msg.view_once_message_v2.is_none()
            && msg.edited_message.is_none();
        if !is_skdm_only || decoded_message.is_none() {
            decoded_message = Some(msg);
        }
    }

    let Some(raw_message) = decoded_message else {
        return Ok(None);
    };
    let message = raw_message.normalize().clone();

    Ok(Some(WebMessageInfo {
        key: ProtoMessageKey {
            remote_jid: Some(env.chat_id),
            from_me: Some(env.from_me),
            id: Some(env.id),
            participant: if env.is_group { Some(env.author) } else { None },
        },
        message: Some(message),
        message_timestamp: Some(env.timestamp),
        status: None,
        participant: if env.is_group { Some(env.sender) } else { None },
        push_name: env.push_name,
    }))
}
