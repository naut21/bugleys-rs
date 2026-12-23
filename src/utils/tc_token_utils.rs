use crate::utils::generics::unix_timestamp_seconds;
use crate::wa_binary::{
    is_hosted_lid_user, is_hosted_pn_user, is_jid_meta_ai, is_lid_user, is_pn_user, jid_decode,
};
use once_cell::sync::Lazy;
use regex::Regex;

static BOT_PHONE_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^1313555\d{4}$|^131655500\d{2}$").expect("valid bot regex"));
const AI_HUB_LID_USER: &str = "165332417282214";
const TC_TOKEN_BUCKET_DURATION: u64 = 604_800; // 7 days
const TC_TOKEN_NUM_BUCKETS: u64 = 4; // ~28-day rolling window
pub const TC_TOKEN_INDEX_KEY: &str = "__index";

/// Mirrors WA Web's `Wid.isRegularUser()` (user && !PSA && !Bot && !AiHub).
pub fn is_regular_user(jid: &str) -> bool {
    let Some(decoded) = jid_decode(jid) else {
        return false;
    };
    if decoded.user.is_empty() || decoded.user == "0" {
        return false;
    }
    if BOT_PHONE_REGEX.is_match(&decoded.user) {
        return false;
    }
    if is_jid_meta_ai(jid) {
        return false;
    }
    if decoded.user == AI_HUB_LID_USER && decoded.server == "lid" {
        return false;
    }
    is_pn_user(jid)
        || is_lid_user(jid)
        || is_hosted_pn_user(jid)
        || is_hosted_lid_user(jid)
        || jid.ends_with("@c.us")
}

pub fn is_tc_token_expired(timestamp: Option<u64>) -> bool {
    let Some(ts) = timestamp else {
        return true;
    };
    let now = unix_timestamp_seconds();
    let current_bucket = now / TC_TOKEN_BUCKET_DURATION;
    let cutoff_bucket = current_bucket.saturating_sub(TC_TOKEN_NUM_BUCKETS - 1);
    let cutoff_ts = cutoff_bucket * TC_TOKEN_BUCKET_DURATION;
    ts < cutoff_ts
}

pub fn should_send_new_tc_token(sender_timestamp: Option<u64>) -> bool {
    let Some(ts) = sender_timestamp else {
        return true;
    };
    let now = unix_timestamp_seconds();
    let current_bucket = now / TC_TOKEN_BUCKET_DURATION;
    let sender_bucket = ts / TC_TOKEN_BUCKET_DURATION;
    current_bucket > sender_bucket
}
