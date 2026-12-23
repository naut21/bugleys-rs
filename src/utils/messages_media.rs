//! Async HTTP media upload/download and WhatsApp Web version fetcher
//! mirroring `lib/Utils/messages-media.js` and `lib/Utils/generics.js`.

use crate::defaults::{DEFAULT_ORIGIN, MEDIA_PATH_MAP, UPLOAD_TIMEOUT_MS, VERSION};
use crate::error::{BugleysError, Result};
use crate::socket::MediaConnInfo;
use crate::utils::crypto::random_bytes;
use crate::utils::media_sidecar::{
    decrypt_media_payload, encrypt_media_payload, get_url_from_direct_path,
};
use crate::utils::wa_web_version::parse_wa_web_version;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadedMedia {
    pub url: String,
    pub direct_path: String,
    pub media_key: Vec<u8>,
    pub file_sha256: Vec<u8>,
    pub file_enc_sha256: Vec<u8>,
    pub file_length: usize,
}

#[derive(Debug, Deserialize)]
struct MmsUploadResponse {
    url: Option<String>,
    direct_path: Option<String>,
}

/// Formats the WhatsApp MMS upload URL for a given host, media type, encrypted SHA-256, and auth token.
pub fn build_media_upload_url(
    hostname: &str,
    media_type: &str,
    file_enc_sha256: &[u8],
    auth: &str,
) -> Result<String> {
    let path = MEDIA_PATH_MAP.get(media_type).copied().ok_or_else(|| {
        BugleysError::InvalidArgument(format!("unsupported media type: {media_type}"))
    })?;
    let token = URL_SAFE_NO_PAD.encode(file_enc_sha256);
    Ok(format!(
        "https://{hostname}{path}/{token}?auth={auth}&token={token}"
    ))
}

/// Encrypts `plaintext` with a fresh 32-byte media key and uploads it to the first working host in `media_conn`.
pub async fn upload_encrypted_media(
    plaintext: &[u8],
    media_type: &str,
    media_conn: &MediaConnInfo,
) -> Result<UploadedMedia> {
    let media_key = random_bytes(32);
    let encrypted = encrypt_media_payload(plaintext, &media_key, media_type)?;

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(UPLOAD_TIMEOUT_MS))
        .build()
        .map_err(|e| BugleysError::WebSocket(e.to_string()))?;

    let mut last_err = BugleysError::boom(502, "No media hosts available");
    for host in &media_conn.hosts {
        let url = build_media_upload_url(
            &host.hostname,
            media_type,
            &encrypted.file_enc_sha256,
            &media_conn.auth,
        )?;
        match client
            .post(&url)
            .header("Origin", DEFAULT_ORIGIN)
            .header("Content-Type", "application/octet-stream")
            .body(encrypted.media_enc.clone())
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let parsed: MmsUploadResponse = resp
                    .json()
                    .await
                    .map_err(|e| BugleysError::boom(502, format!("invalid upload JSON: {e}")))?;
                if let (Some(media_url), Some(direct_path)) = (parsed.url, parsed.direct_path) {
                    return Ok(UploadedMedia {
                        url: media_url,
                        direct_path,
                        media_key,
                        file_sha256: encrypted.file_sha256,
                        file_enc_sha256: encrypted.file_enc_sha256,
                        file_length: encrypted.file_length,
                    });
                }
                last_err = BugleysError::boom(502, "Upload response missing url/direct_path");
            }
            Ok(resp) => {
                last_err = BugleysError::boom(
                    resp.status().as_u16(),
                    format!("Media upload failed on {}", host.hostname),
                );
            }
            Err(e) => {
                last_err = BugleysError::WebSocket(e.to_string());
            }
        }
    }

    Err(last_err)
}

/// Downloads an encrypted WhatsApp media blob from a full URL or `direct_path` and decrypts/verifies it.
pub async fn download_and_decrypt_media(
    url_or_direct_path: &str,
    media_key: &[u8],
    media_type: &str,
) -> Result<Vec<u8>> {
    let url = if url_or_direct_path.starts_with("http://")
        || url_or_direct_path.starts_with("https://")
    {
        url_or_direct_path.to_string()
    } else {
        get_url_from_direct_path(url_or_direct_path)
    };

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(UPLOAD_TIMEOUT_MS))
        .build()
        .map_err(|e| BugleysError::WebSocket(e.to_string()))?;

    let resp = client
        .get(&url)
        .header("Origin", DEFAULT_ORIGIN)
        .send()
        .await
        .map_err(|e| BugleysError::WebSocket(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(BugleysError::boom(
            resp.status().as_u16(),
            format!("Media download failed from {url}"),
        ));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| BugleysError::WebSocket(e.to_string()))?;
    decrypt_media_payload(&bytes, media_key, media_type)
}

/// Fetches the latest WhatsApp Web version tuple from `https://web.whatsapp.com/sw.js`,
/// falling back to [`VERSION`] if unavailable.
pub async fn fetch_latest_wa_web_version() -> ([u32; 3], bool) {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return (VERSION, false);
    };
    let Ok(resp) = client
        .get("https://web.whatsapp.com/sw.js")
        .header("Origin", DEFAULT_ORIGIN)
        .send()
        .await
    else {
        return (VERSION, false);
    };
    if !resp.status().is_success() {
        return (VERSION, false);
    }
    let Ok(body) = resp.text().await else {
        return (VERSION, false);
    };
    match parse_wa_web_version(&body) {
        Some(v) => (v, true),
        None => (VERSION, false),
    }
}
