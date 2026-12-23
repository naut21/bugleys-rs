use crate::types::{Chat, Contact};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Default, Clone)]
pub struct BufferedEvents {
    pub chats_upsert: HashMap<String, Chat>,
    pub chats_update: HashMap<String, Value>,
    pub chats_delete: HashSet<String>,
    pub contacts_upsert: HashMap<String, Contact>,
    pub contacts_update: HashMap<String, Value>,
    pub messages_upsert: HashMap<String, Value>,
    pub messages_update: HashMap<String, Value>,
    pub messages_delete: Vec<Value>,
    pub message_receipt_update: HashMap<String, Value>,
    pub groups_update: HashMap<String, Value>,
}

impl BufferedEvents {
    pub fn is_empty(&self) -> bool {
        self.chats_upsert.is_empty()
            && self.chats_update.is_empty()
            && self.chats_delete.is_empty()
            && self.contacts_upsert.is_empty()
            && self.contacts_update.is_empty()
            && self.messages_upsert.is_empty()
            && self.messages_update.is_empty()
            && self.messages_delete.is_empty()
            && self.message_receipt_update.is_empty()
            && self.groups_update.is_empty()
    }
}

/// Consolidates and buffers Baileys events during initial sync or burst traffic.
/// Mirrors `makeEventBuffer` in `lib/Utils/event-buffer.js`.
#[derive(Default)]
pub struct EventBuffer {
    buffering: bool,
    buffers_in_progress: usize,
    data: BufferedEvents,
}

impl EventBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_buffering(&self) -> bool {
        self.buffering
    }

    pub fn buffer(&mut self) {
        self.buffers_in_progress += 1;
        self.buffering = true;
    }

    pub fn flush(&mut self, force: bool) -> Option<BufferedEvents> {
        if !self.buffering && !force {
            return None;
        }
        if !force {
            self.buffers_in_progress = self.buffers_in_progress.saturating_sub(1);
            if self.buffers_in_progress > 0 {
                return None;
            }
        } else {
            self.buffers_in_progress = 0;
        }
        self.buffering = false;
        let out = std::mem::take(&mut self.data);
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }

    pub fn upsert_chat(&mut self, chat: Chat) {
        self.data.chats_delete.remove(&chat.id);
        self.data.chats_upsert.insert(chat.id.clone(), chat);
    }

    pub fn delete_chat(&mut self, chat_id: impl Into<String>) {
        let id = chat_id.into();
        self.data.chats_upsert.remove(&id);
        self.data.chats_update.remove(&id);
        self.data.chats_delete.insert(id);
    }

    pub fn update_chat(&mut self, chat_id: impl Into<String>, update: Value) {
        let id = chat_id.into();
        if self.data.chats_delete.contains(&id) {
            return;
        }
        self.data.chats_update.insert(id, update);
    }

    pub fn upsert_contact(&mut self, contact: Contact) {
        self.data
            .contacts_upsert
            .insert(contact.id.clone(), contact);
    }

    pub fn upsert_message(&mut self, key: impl Into<String>, message: Value) {
        self.data.messages_upsert.insert(key.into(), message);
    }

    pub fn update_message(&mut self, key: impl Into<String>, update: Value) {
        self.data.messages_update.insert(key.into(), update);
    }

    pub fn delete_message(&mut self, payload: Value) {
        self.data.messages_delete.push(payload);
    }

    pub fn update_receipt(&mut self, key: impl Into<String>, receipt: Value) {
        self.data.message_receipt_update.insert(key.into(), receipt);
    }

    pub fn update_group(&mut self, group_id: impl Into<String>, update: Value) {
        self.data.groups_update.insert(group_id.into(), update);
    }
}
