use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Status codes mirroring `DisconnectReason` in `lib/Types/index.js`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum DisconnectReason {
    ConnectionClosed = 428,
    ConnectionLost = 408,
    ConnectionReplaced = 440,
    LoggedOut = 401,
    BadSession = 500,
    RestartRequired = 515,
    MultideviceMismatch = 411,
    Forbidden = 403,
    UnavailableService = 503,
}

impl DisconnectReason {
    pub const TIMED_OUT: u16 = 408;

    pub fn code(self) -> u16 {
        self as u16
    }

    pub fn from_code(code: u16) -> Option<Self> {
        match code {
            428 => Some(Self::ConnectionClosed),
            408 => Some(Self::ConnectionLost),
            440 => Some(Self::ConnectionReplaced),
            401 => Some(Self::LoggedOut),
            500 => Some(Self::BadSession),
            515 => Some(Self::RestartRequired),
            411 => Some(Self::MultideviceMismatch),
            403 => Some(Self::Forbidden),
            503 => Some(Self::UnavailableService),
            _ => None,
        }
    }
}

/// Mirrors `SyncState` in `lib/Types/State.js`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SyncState {
    Connecting = 0,
    AwaitingInitialSync = 1,
    Syncing = 2,
    Online = 3,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPair {
    pub public: Vec<u8>,
    pub private: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedKeyPair {
    pub key_pair: KeyPair,
    pub signature: Vec<u8>,
    pub key_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    pub id: String,
    pub lid: Option<String>,
    pub phone_number: Option<String>,
    pub name: Option<String>,
    pub notify: Option<String>,
    pub verified_name: Option<String>,
    pub img_url: Option<String>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDetails {
    pub details: Option<Vec<u8>>,
    pub account_signature_key: Option<Vec<u8>>,
    pub account_signature: Option<Vec<u8>>,
    pub device_signature: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationCreds {
    pub noise_key: KeyPair,
    pub pairing_ephemeral_key_pair: KeyPair,
    pub signed_identity_key: KeyPair,
    pub signed_pre_key: SignedKeyPair,
    pub registration_id: u32,
    pub adv_secret_key: String,
    pub next_pre_key_id: u32,
    pub first_unuploaded_pre_key_id: u32,
    pub account_sync_counter: u32,
    pub processed_history_messages: Vec<serde_json::Value>,
    pub account_settings: AccountSettings,
    pub registered: bool,
    pub pairing_code: Option<String>,
    pub last_prop_hash: Option<String>,
    pub routing_info: Option<Vec<u8>>,
    pub me: Option<Contact>,
    pub account: Option<AccountDetails>,
    pub signal_identities: Vec<serde_json::Value>,
    pub platform: Option<String>,
    pub last_account_sync_timestamp: Option<u64>,
    pub my_app_state_key_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AccountSettings {
    pub unarchive_chats: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum WAMessageStatus {
    Error = 0,
    Pending = 1,
    ServerAck = 2,
    DeliveryAck = 3,
    Read = 4,
    Played = 5,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WAMessageKey {
    pub remote_jid: Option<String>,
    pub remote_jid_alt: Option<String>,
    pub from_me: Option<bool>,
    pub id: Option<String>,
    pub participant: Option<String>,
    pub participant_alt: Option<String>,
    pub addressing_mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupParticipant {
    pub id: String,
    pub lid: Option<String>,
    pub phone_number: Option<String>,
    pub admin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMetadata {
    pub id: String,
    pub addressing_mode: Option<String>,
    pub owner: Option<String>,
    pub owner_pn: Option<String>,
    pub subject: String,
    pub subject_owner: Option<String>,
    pub subject_owner_pn: Option<String>,
    pub subject_time: Option<u64>,
    pub creation: Option<u64>,
    pub desc: Option<String>,
    pub desc_owner: Option<String>,
    pub desc_id: Option<String>,
    pub restrict: Option<bool>,
    pub announce: Option<bool>,
    pub is_community: Option<bool>,
    pub is_community_announce: Option<bool>,
    pub join_approval_mode: Option<bool>,
    pub member_add_mode: Option<bool>,
    pub participants: Vec<GroupParticipant>,
    pub ephemeral_duration: Option<u64>,
    pub size: Option<usize>,
    pub linked_parent: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chat {
    pub id: String,
    pub name: Option<String>,
    pub conversation_timestamp: Option<u64>,
    pub unread_count: Option<i32>,
    pub read_only: Option<bool>,
    pub archived: Option<bool>,
    pub pinned: Option<u64>,
    pub mute_end_time: Option<u64>,
    pub ephemeral_expiration: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallEvent {
    pub chat_id: String,
    pub from: String,
    pub caller_pn: Option<String>,
    pub id: String,
    pub date: u64,
    pub offline: bool,
    pub status: String,
    pub is_video: Option<bool>,
    pub is_group: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    pub id: String,
    pub name: String,
    pub color: i32,
    pub deleted: bool,
    pub predefined_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Product {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub price: Option<i64>,
    pub currency: Option<String>,
    pub retailer_id: Option<String>,
    pub url: Option<String>,
    pub is_hidden: bool,
    pub image_urls: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ConnectionUpdate {
    pub connection: Option<String>,
    pub qr: Option<String>,
    pub received_pending_notifications: Option<bool>,
    pub is_online: Option<bool>,
    pub is_new_login: Option<bool>,
    pub status_code: Option<u16>,
    pub error: Option<String>,
}

/// Unified event enum broadcast by `WASocket`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BaileysEvent {
    ConnectionUpdate(ConnectionUpdate),
    CredsUpdate,
    MessagingHistorySet(crate::utils::history::HistoryBatch),
    HistorySyncError(String),
    ChatsUpsert(Vec<Chat>),
    ChatsUpdate(Vec<serde_json::Value>),
    ChatsDelete(Vec<String>),
    ContactsUpsert(Vec<Contact>),
    ContactsUpdate(Vec<serde_json::Value>),
    MessagesUpsert {
        messages: Vec<serde_json::Value>,
        event_type: String,
    },
    MessagesUpdate(Vec<serde_json::Value>),
    MessagesDelete(serde_json::Value),
    MessageReceiptUpdate(Vec<serde_json::Value>),
    PresenceUpdate {
        id: String,
        presences: HashMap<String, serde_json::Value>,
    },
    GroupsUpsert(Vec<GroupMetadata>),
    GroupsUpdate(Vec<serde_json::Value>),
    GroupParticipantsUpdate {
        id: String,
        author: Option<String>,
        participants: Vec<String>,
        action: String,
    },
    Call(Vec<CallEvent>),
    LabelsEdit(Label),
    BlocklistSet {
        blocklist: Vec<String>,
    },
    BlocklistUpdate {
        blocklist: Vec<String>,
        update_type: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WAPresence {
    Unavailable,
    Available,
    Composing,
    Recording,
    Paused,
}

impl WAPresence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Available => "available",
            Self::Composing => "composing",
            Self::Recording => "recording",
            Self::Paused => "paused",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupParticipantAction {
    Add,
    Remove,
    Promote,
    Demote,
    Modify,
}

impl GroupParticipantAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::Promote => "promote",
            Self::Demote => "demote",
            Self::Modify => "modify",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupSetting {
    Announcement,
    NotAnnouncement,
    Locked,
    Unlocked,
}

impl GroupSetting {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Announcement => "announcement",
            Self::NotAnnouncement => "not_announcement",
            Self::Locked => "locked",
            Self::Unlocked => "unlocked",
        }
    }
}
