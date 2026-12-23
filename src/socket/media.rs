use super::WASocket;
use crate::{
    proto::Message,
    utils::{
        generics::unix_timestamp_seconds,
        messages_media::{upload_encrypted_media, UploadedMedia},
    },
    wa_binary::{is_jid_bot, is_jid_meta_ai, is_jid_newsletter, is_jid_status_broadcast},
    BugleysError, Result,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use lofty::{file::AudioFile, probe::Probe};
use serde_json::{json, Value};
use std::io::Cursor;

#[derive(Debug, Clone, Copy)]
pub enum Media<'a> {
    Image {
        mimetype: &'a str,
        caption: Option<&'a str>,
    },
    Video {
        mimetype: &'a str,
        caption: Option<&'a str>,
        gif_playback: bool,
    },
    Audio {
        mimetype: &'a str,
        seconds: u32,
        ptt: bool,
    },
    Document {
        mimetype: &'a str,
        file_name: &'a str,
        caption: Option<&'a str>,
    },
    Sticker {
        animated: bool,
    },
}
impl Media<'_> {
    fn kind(self) -> &'static str {
        match self {
            Self::Image { .. } => "image",
            Self::Video { .. } => "video",
            Self::Audio { .. } => "audio",
            Self::Document { .. } => "document",
            Self::Sticker { .. } => "sticker",
        }
    }
    pub fn payload(self, upload: &UploadedMedia) -> Value {
        let mut value = json!({"url":upload.url,"directPath":upload.direct_path,"mediaKey":STANDARD.encode(&upload.media_key),"fileSha256":STANDARD.encode(&upload.file_sha256),"fileEncSha256":STANDARD.encode(&upload.file_enc_sha256),"fileLength":upload.file_length.to_string(),"mediaKeyTimestamp":unix_timestamp_seconds().to_string()});
        let (mime, caption) = match self {
            Self::Image { mimetype, caption } => (mimetype, caption),
            Self::Video {
                mimetype,
                caption,
                gif_playback,
            } => {
                value["gifPlayback"] = json!(gif_playback);
                (mimetype, caption)
            }
            Self::Audio {
                mimetype,
                seconds,
                ptt,
            } => {
                value["seconds"] = json!(seconds);
                value["ptt"] = json!(ptt);
                (mimetype, None)
            }
            Self::Document {
                mimetype,
                file_name,
                caption,
            } => {
                value["fileName"] = json!(file_name);
                (mimetype, caption)
            }
            Self::Sticker { animated } => {
                value["isAnimated"] = json!(animated);
                ("image/webp", None)
            }
        };
        value["mimetype"] = json!(mime);
        if let Some(caption) = caption {
            value["caption"] = json!(caption);
        }
        value
    }
    pub fn message(self, upload: &UploadedMedia) -> Result<Message> {
        Message::from_proto_json(&json!({(format!("{}Message",self.kind())):self.payload(upload)}))
    }
}

pub fn sticker_sound(jid: &str, audio: &[u8]) -> Result<Media<'static>> {
    if is_jid_newsletter(jid)
        || is_jid_status_broadcast(jid)
        || is_jid_bot(jid)
        || is_jid_meta_ai(jid)
    {
        return Err(BugleysError::boom(
            400,
            "Sticker sound is unavailable for this destination",
        ));
    }
    if audio.len() > 1_000_000 {
        return Err(BugleysError::boom(400, "Sticker sound exceeds 1 MB"));
    }
    let mimetype = if audio.starts_with(b"OggS")
        && audio[..audio.len().min(512)]
            .windows(8)
            .any(|w| w == b"OpusHead")
    {
        "audio/ogg; codecs=opus"
    } else if audio.get(4..8) == Some(b"ftyp") {
        "audio/mp4"
    } else {
        return Err(BugleysError::boom(
            400,
            "Expected Ogg Opus or MP4/M4A audio",
        ));
    };
    let track = Probe::new(Cursor::new(audio))
        .guess_file_type()?
        .read()
        .map_err(|_| BugleysError::boom(400, "Unreadable audio"))?;
    let duration = track.properties().duration();
    if duration.is_zero() || duration > std::time::Duration::from_secs(30) {
        return Err(BugleysError::boom(
            400,
            "Expected up to 30 seconds of audio",
        ));
    }
    Ok(Media::Audio {
        mimetype,
        seconds: duration.as_secs_f64().ceil() as u32,
        ptt: false,
    })
}

impl WASocket {
    pub async fn send_media(&self, jid: &str, bytes: &[u8], media: Media<'_>) -> Result<String> {
        if bytes.is_empty() {
            return Err(BugleysError::boom(400, "Empty media"));
        }
        let upload = self.upload_media(bytes, media.kind()).await?;
        self.send_message(jid, media.message(&upload)?).await
    }
    /// Accepts a prepared WebP and an optional Ogg Opus or M4A sound.
    pub async fn send_sticker(
        &self,
        jid: &str,
        webp: &[u8],
        sound: Option<&[u8]>,
    ) -> Result<String> {
        if !webp.starts_with(b"RIFF") || webp.get(8..12) != Some(b"WEBP") {
            return Err(BugleysError::boom(400, "Expected a WebP sticker"));
        }
        let sticker = Media::Sticker {
            animated: webp.get(12..16) == Some(b"VP8X")
                && webp.get(20).is_some_and(|flags| flags & 2 != 0),
        };
        let Some(audio) = sound else {
            return self.send_media(jid, webp, sticker).await;
        };
        let audio_kind = sticker_sound(jid, audio)?;
        let conn = self.refresh_media_conn().await?;
        let (image, track) = tokio::try_join!(
            upload_encrypted_media(webp, "sticker", &conn),
            upload_encrypted_media(audio, "audio", &conn)
        )?;
        let mut payload = sticker.payload(&image);
        payload["audioMessage"] = audio_kind.payload(&track);
        self.send_proto_json(
            jid,
            &json!({"audioStickerMessage":{"message":{"stickerMessage":payload}}}),
        )
        .await
    }
}
