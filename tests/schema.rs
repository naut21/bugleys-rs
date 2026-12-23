use bugleys::proto::{schema, Message};
use serde_json::json;

#[test]
fn sound_sticker() {
    let value = json!({"audioStickerMessage":{"message":{"stickerMessage":{"isAnimated":true,"audioMessage":{"url":"x","seconds":2}}}}});
    let msg = Message::from_proto_json(&value).unwrap();
    assert_eq!(msg.to_proto_json().unwrap(), value);
    assert_eq!(
        schema::descriptor("proto.Message")
            .unwrap()
            .get_field(134)
            .unwrap()
            .name(),
        "audioStickerMessage"
    );
}

#[test]
fn media_uploads_survive_cache() {
    use bugleys::{socket::media::Media, utils::messages_media::UploadedMedia};
    let upload = UploadedMedia {
        url: "https://example.org".into(),
        direct_path: "/mms".into(),
        media_key: vec![1; 32],
        file_sha256: vec![2; 32],
        file_enc_sha256: vec![3; 32],
        file_length: 42,
    };
    for (field, media) in [
        ("stickerMessage", Media::Sticker { animated: true }),
        (
            "imageMessage",
            Media::Image {
                mimetype: "image/jpeg",
                caption: Some("hola"),
            },
        ),
        (
            "videoMessage",
            Media::Video {
                mimetype: "video/mp4",
                caption: None,
                gif_playback: true,
            },
        ),
        (
            "audioMessage",
            Media::Audio {
                mimetype: "audio/ogg; codecs=opus",
                seconds: 2,
                ptt: true,
            },
        ),
        (
            "documentMessage",
            Media::Document {
                mimetype: "application/pdf",
                file_name: "foo.pdf",
                caption: Some("a"),
            },
        ),
    ] {
        let m = media.message(&upload).unwrap();
        let cached: Message = serde_json::from_value(serde_json::to_value(&m).unwrap()).unwrap();
        assert_eq!(cached.encode(), m.encode());
        let value = cached.to_proto_json().unwrap();
        assert_eq!(value[field]["fileLength"], "42");
        assert!(value[field]["mediaKeyTimestamp"].is_string());
        assert_eq!(value[field]["directPath"], "/mms");
    }
}

#[test]
fn extensions_and_edits() {
    let mut msg = Message::from_proto_json(
        &json!({"imageMessage":{"caption":"a","width":128},"conversation":"abc"}),
    )
    .unwrap();
    msg.conversation = Some("changed".into());
    let encoded = msg.to_proto_json().unwrap();
    assert_eq!(encoded["imageMessage"]["width"], 128);
    assert_eq!(encoded["conversation"], "changed");
    let unknown = bugleys::utils::proto_wire::bytes_field(20000, b"future");
    assert_eq!(Message::decode(&unknown).unwrap().encode(), unknown);
    assert!(Message::from_proto_json(&json!({"typo":true})).is_err());
}

#[test]
fn sound_limits() {
    use bugleys::socket::media::sticker_sound;
    for sample in [&b"OggSOpusHead"[..], &[0u8; 8][..], &vec![0; 1_000_001]] {
        assert!(sticker_sound("1@s.whatsapp.net", sample).is_err());
    }
}

#[tokio::test]
async fn inline_history() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use bugleys::utils::history::process_history_notification;
    use std::io::Write;
    let input = json!({"syncType":3,"progress":77,"conversations":[{"id":"1@lid","pnJid":"2@s.whatsapp.net","displayName":"A","messages":[{"message":{"messageTimestamp":"5","message":{"conversation":"new"}}},{"message":{"messageTimestamp":"3","message":{"conversation":"old"}}}]}]});
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&schema::encode_json("proto.HistorySync", &input).unwrap())
        .unwrap();
    let batch = process_history_notification(
        json!({"initialHistBootstrapInlinePayload":STANDARD.encode(z.finish().unwrap())}),
    )
    .await
    .unwrap();
    assert_eq!(batch.progress, Some(77));
    assert_eq!(batch.messages.len(), 2);
    assert_eq!(batch.chats[0]["messages"].as_array().unwrap().len(), 1);
    assert_eq!(batch.chats[0]["lastMessageRecvTimestamp"], "5");
    assert_eq!(batch.lid_pn_mappings[0].1, "2@s.whatsapp.net");
    assert_eq!(batch.contacts[0]["name"], "A");
}

/// One value per field, compared against the digest of the sorted encodings
/// from protococktail 3.1058448691.0 using Type.encode(Type.fromObject(input)).
#[test]
fn protococktail_vectors() {
    use prost_reflect::Kind;
    let root = schema::descriptor("proto.Message").unwrap();
    let mut rows = std::collections::BTreeMap::new();
    for msg in root
        .parent_pool()
        .all_messages()
        .filter(|m| !m.is_map_entry())
    {
        for field in msg.fields() {
            let mut value = match field.kind() {
                Kind::String => json!("Zyn"),
                Kind::Bytes => json!("AQI="),
                Kind::Float => json!(1.5),
                Kind::Double => json!(2.5),
                Kind::Bool => json!(true),
                Kind::Message(_) => json!({}),
                _ => json!(3),
            };
            if field.is_map() {
                value = if field.name() == "musicUserIdMap" {
                    json!({"a":"x"})
                } else {
                    json!({"1":{}})
                };
            } else if field.is_list() {
                value = json!([value]);
            }
            let input = json!({(field.name()):value});
            let bytes = schema::encode_json(msg.full_name(), &input).unwrap();
            let decoded = schema::decode_json(msg.full_name(), &bytes).unwrap();
            assert_eq!(
                schema::encode_json(msg.full_name(), &decoded).unwrap(),
                bytes
            );
            if msg.full_name() == "proto.Message" {
                assert_eq!(Message::decode(&bytes).unwrap().encode(), bytes);
            }
            rows.insert(
                (msg.full_name().to_owned(), field.name().to_owned()),
                hex::encode(bytes),
            );
        }
    }
    assert_eq!(rows.len(), 3205);
    let text: String = rows
        .into_iter()
        .map(|((name, field), hex)| format!("{name} {field} {hex}\n"))
        .collect();
    assert_eq!(
        hex::encode(bugleys::utils::crypto::sha256(text.as_bytes())),
        "ec2b01953186880e00148b89ef0860dd266a3926ce16821b626257fbbf344413"
    );
}
