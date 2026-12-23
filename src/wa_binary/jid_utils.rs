use once_cell::sync::Lazy;
use regex::Regex;

pub const S_WHATSAPP_NET: &str = "@s.whatsapp.net";
pub const OFFICIAL_BIZ_JID: &str = "16505361212@c.us";
pub const SERVER_JID: &str = "server@c.us";
pub const PSA_WID: &str = "0@c.us";
pub const STORIES_JID: &str = "status@broadcast";
pub const META_AI_JID: &str = "13135550002@c.us";
pub const META_AI_BOT_JID: &str = "867051314767696@bot";

static BOT_REGEXP: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^1313555\d{4}$|^131655500\d{2}$").expect("valid bot regex"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WaJidDomains {
    WhatsApp = 0,
    Lid = 1,
    Hosted = 128,
    HostedLid = 129,
}

impl WaJidDomains {
    pub fn from_u8(v: u8) -> u8 {
        v
    }
}

pub fn get_server_from_domain_type(initial_server: &str, domain_type: u8) -> &str {
    match domain_type {
        1 => "lid",
        128 => "hosted",
        129 => "hosted.lid",
        _ => initial_server,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullJid {
    pub user: String,
    pub server: String,
    pub domain_type: u8,
    pub device: Option<u16>,
}

pub fn jid_encode(user: &str, server: &str, device: Option<u16>, agent: Option<u8>) -> String {
    let mut out = String::with_capacity(user.len() + server.len() + 12);
    out.push_str(user);
    if let Some(a) = agent {
        if a != 0 {
            out.push('_');
            out.push_str(&a.to_string());
        }
    }
    if let Some(d) = device {
        if d != 0 {
            out.push(':');
            out.push_str(&d.to_string());
        }
    }
    out.push('@');
    out.push_str(server);
    out
}

pub fn jid_decode(jid: &str) -> Option<FullJid> {
    let sep_idx = jid.find('@')?;
    let server = &jid[sep_idx + 1..];
    let user_combined = &jid[..sep_idx];
    let mut colon_iter = user_combined.split(':');
    let user_agent = colon_iter.next().unwrap_or("");
    let device_str = colon_iter.next();

    let mut under_iter = user_agent.split('_');
    let user = under_iter.next().unwrap_or("");
    let agent_str = under_iter.next();

    let domain_type = if server == "lid" {
        WaJidDomains::Lid as u8
    } else if server == "hosted" {
        WaJidDomains::Hosted as u8
    } else if server == "hosted.lid" {
        WaJidDomains::HostedLid as u8
    } else if let Some(a) = agent_str.filter(|s| !s.is_empty()) {
        a.parse::<u8>().unwrap_or(WaJidDomains::WhatsApp as u8)
    } else {
        WaJidDomains::WhatsApp as u8
    };

    let device = match device_str {
        Some(s) if !s.is_empty() => s.parse::<u16>().ok(),
        _ => None,
    };

    Some(FullJid {
        server: server.to_string(),
        user: user.to_string(),
        domain_type,
        device,
    })
}

pub fn are_jids_same_user(jid1: &str, jid2: &str) -> bool {
    match (jid_decode(jid1), jid_decode(jid2)) {
        (Some(a), Some(b)) => a.user == b.user,
        _ => false,
    }
}

pub fn is_jid_meta_ai(jid: &str) -> bool {
    jid.ends_with("@bot")
}

pub fn is_pn_user(jid: &str) -> bool {
    jid.ends_with("@s.whatsapp.net")
}

pub fn is_lid_user(jid: &str) -> bool {
    jid.ends_with("@lid")
}

pub fn is_jid_broadcast(jid: &str) -> bool {
    jid.ends_with("@broadcast")
}

pub fn is_jid_group(jid: &str) -> bool {
    jid.ends_with("@g.us")
}

pub fn is_jid_status_broadcast(jid: &str) -> bool {
    jid == STORIES_JID
}

pub fn is_jid_newsletter(jid: &str) -> bool {
    jid.ends_with("@newsletter")
}

pub fn is_hosted_pn_user(jid: &str) -> bool {
    jid.ends_with("@hosted")
}

pub fn is_hosted_lid_user(jid: &str) -> bool {
    jid.ends_with("@hosted.lid")
}

pub fn is_jid_bot(jid: &str) -> bool {
    if !jid.ends_with("@c.us") {
        return false;
    }
    let user = jid.split('@').next().unwrap_or("");
    BOT_REGEXP.is_match(user)
}

pub fn jid_normalized_user(jid: &str) -> String {
    let Some(result) = jid_decode(jid) else {
        return String::new();
    };
    let server = if result.server == "c.us" {
        "s.whatsapp.net"
    } else {
        &result.server
    };
    jid_encode(&result.user, server, None, None)
}

pub fn transfer_device(from_jid: &str, to_jid: &str) -> Option<String> {
    let device_id = jid_decode(from_jid).and_then(|d| d.device).unwrap_or(0);
    let to_decoded = jid_decode(to_jid)?;
    Some(jid_encode(
        &to_decoded.user,
        &to_decoded.server,
        Some(device_id),
        None,
    ))
}
