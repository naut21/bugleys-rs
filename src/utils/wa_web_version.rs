use once_cell::sync::Lazy;
use regex::Regex;

static CLIENT_REVISION_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#""client_revision"\s*:\s*(\d+)"#).expect("valid revision regex"));

/// Extracts `[2, 3000, client_revision]` from WhatsApp Web's `sw.js` / check-update HTML body.
pub fn parse_wa_web_version(body: &str) -> Option<[u32; 3]> {
    let caps = CLIENT_REVISION_RE.captures(body)?;
    let rev = caps.get(1)?.as_str().parse::<u32>().ok()?;
    Some([2, 3000, rev])
}
