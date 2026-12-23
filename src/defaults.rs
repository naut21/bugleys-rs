use once_cell::sync::Lazy;
use std::collections::HashMap;

/// WhatsApp Web client version tuple `[major, minor, patch]`.
pub const VERSION: [u32; 3] = [2, 3000, 1060042243];

pub const UNAUTHORIZED_CODES: &[u16] = &[401, 403, 419];
pub const DEFAULT_ORIGIN: &str = "https://web.whatsapp.com";
pub const DEFAULT_WS_URL: &str = "wss://web.whatsapp.com/ws/chat";
pub const CALL_VIDEO_PREFIX: &str = "https://call.whatsapp.com/video/";
pub const CALL_AUDIO_PREFIX: &str = "https://call.whatsapp.com/voice/";
pub const DEF_CALLBACK_PREFIX: &str = "CB:";
pub const DEF_TAG_PREFIX: &str = "TAG:";
pub const PHONE_CONNECTION_CB: &str = "CB:Pong";

pub const WA_ADV_ACCOUNT_SIG_PREFIX: &[u8] = &[6, 0];
pub const WA_ADV_DEVICE_SIG_PREFIX: &[u8] = &[6, 1];
pub const WA_ADV_HOSTED_ACCOUNT_SIG_PREFIX: &[u8] = &[6, 5];
pub const WA_ADV_HOSTED_DEVICE_SIG_PREFIX: &[u8] = &[6, 6];

pub const WA_DEFAULT_EPHEMERAL: u64 = 7 * 24 * 60 * 60;
/// Status messages older than 24 hours are considered expired.
pub const STATUS_EXPIRY_SECONDS: u64 = 24 * 60 * 60;
/// WA Web enforces a 14-day maximum age for placeholder resend requests.
pub const PLACEHOLDER_MAX_AGE_SECONDS: u64 = 14 * 24 * 60 * 60;

pub const NOISE_MODE: &[u8] = b"Noise_XX_25519_AESGCM_SHA256\0\0\0\0";
/// WABinary dictionary version (WAWapDict).
pub const DICT_VERSION: u8 = 3;
pub const KEY_BUNDLE_TYPE: &[u8] = &[5];
pub const NOISE_WA_HEADER: [u8; 4] = [87, 65, 6, DICT_VERSION];

pub const URL_REGEX_STR: &str =
    r"https://(?![^:@/\s]+:[^:@/\s]+@)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(:\d+)?(/[^\s]*)?";

pub struct WaCertDetails {
    pub serial: u32,
    pub issuer: &'static str,
    pub public_key: [u8; 32],
}

pub const WA_CERT_DETAILS: WaCertDetails = WaCertDetails {
    serial: 0,
    issuer: "WhatsAppLongTerm1",
    public_key: [
        0x14, 0x23, 0x75, 0x57, 0x4d, 0x0a, 0x58, 0x71, 0x66, 0xaa, 0xe7, 0x1e, 0xbe, 0x51, 0x64,
        0x37, 0xc4, 0xa2, 0x8b, 0x73, 0xe3, 0x69, 0x5c, 0x6c, 0xe1, 0xf7, 0xf9, 0x54, 0x5d, 0xa8,
        0xee, 0x6b,
    ],
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistorySyncType {
    InitialBootstrap = 0,
    InitialStatusV3 = 1,
    Full = 2,
    Recent = 3,
    PushName = 4,
    NonBlockingData = 5,
    OnDemand = 6,
    RecentConversationsOnDemand = 7,
}

pub const PROCESSABLE_HISTORY_TYPES: &[HistorySyncType] = &[
    HistorySyncType::InitialBootstrap,
    HistorySyncType::PushName,
    HistorySyncType::Recent,
    HistorySyncType::Full,
    HistorySyncType::OnDemand,
    HistorySyncType::NonBlockingData,
    HistorySyncType::InitialStatusV3,
    HistorySyncType::RecentConversationsOnDemand,
];

pub mod default_cache_ttls {
    pub const SIGNAL_STORE: u64 = 5 * 60;
    pub const MSG_RETRY: u64 = 60 * 60;
    pub const CALL_OFFER: u64 = 5 * 60;
    pub const USER_DEVICES: u64 = 5 * 60;
}

pub mod time_ms {
    pub const MINUTE: u64 = 60 * 1000;
    pub const HOUR: u64 = 60 * 60 * 1000;
    pub const DAY: u64 = 24 * 60 * 60 * 1000;
    pub const WEEK: u64 = 7 * 24 * 60 * 60 * 1000;
}

/// 120s timeout for history sync stall detection.
pub const HISTORY_SYNC_PAUSED_TIMEOUT_MS: u64 = 120_000;
pub const MIN_PREKEY_COUNT: usize = 5;
/// Stanzas asked for in each offline_batch request during offline catch-up.
pub const OFFLINE_BATCH_SIZE: usize = 100;
/// Quiet time after the last offline stanza before the next batch is requested.
pub const OFFLINE_BATCH_DEBOUNCE_MS: u64 = 100;
pub const INITIAL_PREKEY_COUNT: usize = 812;
pub const UPLOAD_TIMEOUT_MS: u64 = 30_000;

pub static MEDIA_PATH_MAP: Lazy<HashMap<&'static str, &'static str>> = Lazy::new(|| {
    let mut m = HashMap::new();
    m.insert("image", "/mms/image");
    m.insert("video", "/mms/video");
    m.insert("document", "/mms/document");
    m.insert("audio", "/mms/audio");
    m.insert("sticker", "/mms/image");
    m.insert("thumbnail-link", "/mms/thumbnail-link");
    m.insert("product-catalog-image", "/product/image");
    m.insert("md-app-state", "");
    m.insert("md-msg-hist", "/mms/md-app-state");
    m.insert("biz-cover-photo", "/pps/biz-cover-photo");
    m.insert("group-history", "/mms/group-history");
    m.insert("sticker-pack", "/mms/sticker-pack");
    m.insert("thumbnail-sticker-pack", "/mms/thumbnail-sticker-pack");
    m
});

pub static MEDIA_HKDF_KEY_MAPPING: Lazy<HashMap<&'static str, &'static str>> = Lazy::new(|| {
    let mut m = HashMap::new();
    m.insert("audio", "Audio");
    m.insert("document", "Document");
    m.insert("gif", "Video");
    m.insert("image", "Image");
    m.insert("ppic", "");
    m.insert("product", "Image");
    m.insert("ptt", "Audio");
    m.insert("sticker", "Image");
    m.insert("video", "Video");
    m.insert("thumbnail-document", "Document Thumbnail");
    m.insert("thumbnail-image", "Image Thumbnail");
    m.insert("thumbnail-video", "Video Thumbnail");
    m.insert("thumbnail-link", "Link Thumbnail");
    m.insert("md-msg-hist", "History");
    m.insert("md-app-state", "App State");
    m.insert("product-catalog-image", "");
    m.insert("payment-bg-image", "Payment Background");
    m.insert("ptv", "Video");
    m.insert("biz-cover-photo", "Image");
    m.insert("group-history", "Group History");
    m.insert("sticker-pack", "Sticker Pack");
    m.insert("thumbnail-sticker-pack", "Sticker Pack Thumbnail");
    m
});

/// Media types whose HKDF info is not of the form `WhatsApp <name> Keys`.
pub static MEDIA_HKDF_INFO_OVERRIDES: Lazy<HashMap<&'static str, &'static str>> = Lazy::new(|| {
    let mut m = HashMap::new();
    m.insert("group-history", "Group History");
    m
});

pub fn media_keys() -> Vec<&'static str> {
    MEDIA_PATH_MAP.keys().copied().collect()
}

#[derive(Debug, Clone)]
pub struct TransactionOpts {
    pub max_commit_retries: usize,
    pub delay_between_tries_ms: u64,
}

impl Default for TransactionOpts {
    fn default() -> Self {
        Self {
            max_commit_retries: 10,
            delay_between_tries_ms: 3000,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AppStateMacVerification {
    pub patch: bool,
    pub snapshot: bool,
}

#[derive(Debug, Clone)]
pub struct ConnectionConfig {
    pub version: [u32; 3],
    pub browser: [String; 3],
    pub wa_web_socket_url: String,
    pub connect_timeout_ms: u64,
    pub keep_alive_interval_ms: u64,
    pub emit_own_events: bool,
    pub default_query_timeout_ms: u64,
    pub custom_upload_hosts: Vec<String>,
    pub retry_request_delay_ms: u64,
    pub max_msg_retry_count: usize,
    pub fire_init_queries: bool,
    pub mark_online_on_connect: bool,
    pub sync_full_history: bool,
    pub drop_non_admin_messages: bool,
    pub link_preview_image_thumbnail_width: u32,
    pub transaction_opts: TransactionOpts,
    pub generate_high_quality_link_preview: bool,
    pub enable_auto_session_recreation: bool,
    pub enable_recent_message_cache: bool,
    pub app_state_mac_verification: AppStateMacVerification,
    pub country_code: String,
    pub auto_connect: bool,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            version: VERSION,
            browser: [
                "Mac OS".to_string(),
                "Chrome".to_string(),
                "14.4.1".to_string(),
            ],
            wa_web_socket_url: DEFAULT_WS_URL.to_string(),
            connect_timeout_ms: 20_000,
            keep_alive_interval_ms: 30_000,
            emit_own_events: true,
            default_query_timeout_ms: 60_000,
            custom_upload_hosts: Vec::new(),
            retry_request_delay_ms: 250,
            max_msg_retry_count: 5,
            fire_init_queries: true,
            mark_online_on_connect: true,
            sync_full_history: true,
            drop_non_admin_messages: false,
            link_preview_image_thumbnail_width: 192,
            transaction_opts: TransactionOpts::default(),
            generate_high_quality_link_preview: false,
            enable_auto_session_recreation: true,
            enable_recent_message_cache: true,
            app_state_mac_verification: AppStateMacVerification::default(),
            country_code: "US".to_string(),
            auto_connect: true,
        }
    }
}
