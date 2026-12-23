use bugleys::defaults::*;
use bugleys::signal::{
    jid_to_signal_protocol_address, GroupCipherStore, LidMappingStore, SenderKeyName,
};
use bugleys::socket::{
    build_business_catalog_iq, build_community_link_group_iq, build_group_create_iq,
    build_presence_update_node, build_report_message_iq, build_w_mex_query, extract_group_metadata,
    make_wa_socket, parse_w_mex_result, CachedDevice, DeviceCache,
};
use bugleys::types::{DisconnectReason, WAPresence};
use bugleys::utils::auth_utils::init_auth_creds;
use bugleys::utils::browser_utils::{get_platform_id, Browsers};
use bugleys::utils::chat_utils::{
    expand_app_state_keys, generate_content_mac, generate_patch_mac, generate_snapshot_mac,
};
use bugleys::utils::crypto::{
    aes_decrypt, aes_decrypt_ctr, aes_decrypt_gcm, aes_encrypt, aes_encrypt_ctr, aes_encrypt_gcm,
    derive_pairing_code_key, hkdf, hmac_sign, md5, random_bytes, sha256, Curve,
};
use bugleys::utils::generics::{
    bytes_to_crockford, generate_md_tag_prefix, generate_message_id, generate_message_id_v2,
    generate_participant_hash_v2, generate_registration_id, get_error_code_from_stream_error,
    get_status_from_receipt_type, unpad_random_max_16, write_random_pad_max_16,
};
use bugleys::utils::lt_hash::{LtHashAntiTampering, LT_HASH_SIZE};
use bugleys::utils::media_sidecar::{decrypt_media_payload, encrypt_media_payload, get_media_keys};
use bugleys::utils::message_retry_manager::{MessageRetryManager, RetryReason};
use bugleys::utils::message_secret_crypto::{
    decrypt_addon, decrypt_bot_message, encrypt_addon, encrypt_bot_message, AddonCandidate,
    BotMessageCandidate,
};
use bugleys::utils::noise_handler::{iv_for_counter, NoiseFrame, NoiseHandler};
use bugleys::utils::offline_node_processor::OfflineNodeProcessor;
use bugleys::utils::proto_wire::{bytes_field, read_fields, string_field, varint_field, WireValue};
use bugleys::utils::reconnect::{default_reconnect_policy, ReconnectContext, ReconnectInitiator};
use bugleys::utils::stanza_ack::build_ack_stanza;
use bugleys::utils::tc_token_utils::{is_regular_user, is_tc_token_expired};
use bugleys::utils::use_multi_file_auth_state::{fix_file_name, MultiFileAuthState};
use bugleys::wa_binary::{
    are_jids_same_user, assert_node_error_free, binary_node_to_string, decode_binary_node,
    encode_binary_node, get_binary_node_child, get_binary_node_child_string, is_jid_bot,
    is_jid_group, is_lid_user, is_pn_user, jid_decode, jid_encode, jid_normalized_user,
    transfer_device, BinaryNode, META_AI_BOT_JID, S_WHATSAPP_NET,
};
use bugleys::wa_usync::{USyncQuery, USyncUser};
use bugleys::wam::{
    encode_wam, BinaryInfo, WamEventEntry, WamEventPayload, WamValue, WAM_CONSTANTS,
};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Write;

#[test]
fn test_wabinary_round_trip_and_zlib() {
    let node = BinaryNode::new("iq")
        .with_attr("id", "3EB0ABCDEF123456")
        .with_attr("type", "get")
        .with_attr("xmlns", "w:mex")
        .with_attr("to", "1234567890@s.whatsapp.net")
        .with_attr("participant", "1234567890:2@s.whatsapp.net")
        .with_children(vec![
            BinaryNode::new("query")
                .with_attr("query_id", "9876543210")
                .with_bytes(b"hello world binary payload".to_vec()),
            BinaryNode::new("item").with_bytes("custom-utf8-token-value-🚀".as_bytes().to_vec()),
            BinaryNode::new("devices").with_attr("version", "2"),
        ]);

    let encoded = encode_binary_node(&node).expect("encode ok");
    assert_eq!(encoded[0], 0);
    let decoded = decode_binary_node(&encoded).expect("decode ok");
    assert_eq!(decoded, node);

    // Also test zlib compressed frame (flag byte 0x02)
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&encoded[1..]).unwrap();
    let mut compressed = vec![0x02u8];
    compressed.extend_from_slice(&encoder.finish().unwrap());
    let decoded_zlib = decode_binary_node(&compressed).expect("zlib decode ok");
    assert_eq!(decoded_zlib, node);

    assert!(assert_node_error_free(&decoded).is_ok());
    let rendered = binary_node_to_string(&decoded, 0);
    assert!(rendered.contains("<iq "));
    assert!(rendered.contains("</iq>"));
}

#[test]
fn test_jid_utils() {
    assert_eq!(
        jid_encode("15551234567", "s.whatsapp.net", Some(2), None),
        "15551234567:2@s.whatsapp.net"
    );
    let d = jid_decode("15551234567:2@s.whatsapp.net").unwrap();
    assert_eq!(d.user, "15551234567");
    assert_eq!(d.server, "s.whatsapp.net");
    assert_eq!(d.device, Some(2));
    assert_eq!(d.domain_type, 0);

    let lid = jid_decode("99999999:1@lid").unwrap();
    assert_eq!(lid.domain_type, 1);

    assert!(are_jids_same_user(
        "123:0@s.whatsapp.net",
        "123:4@s.whatsapp.net"
    ));
    assert!(is_pn_user("123@s.whatsapp.net"));
    assert!(is_lid_user("123@lid"));
    assert!(is_jid_group("12036302@g.us"));
    assert!(is_jid_bot("13135550002@c.us"));
    assert!(!is_jid_bot("15551234567@c.us"));
    assert_eq!(jid_normalized_user("123:5@c.us"), "123@s.whatsapp.net");
    assert_eq!(
        transfer_device("123:7@s.whatsapp.net", "456@lid").as_deref(),
        Some("456:7@lid")
    );
}

#[test]
fn test_wam_constants_and_encode() {
    assert_eq!(WAM_CONSTANTS.event_count, 313);
    assert_eq!(WAM_CONSTANTS.global_count, 48);

    let mut props = BTreeMap::new();
    props.insert("droppedEventCode".to_string(), WamValue::Int(42));
    props.insert("droppedEventCount".to_string(), WamValue::Int(1));
    props.insert("isFromWamsys".to_string(), WamValue::Bool(true));

    let mut info = BinaryInfo::new(5, 7);
    info.push_event(WamEventEntry {
        name: "WamDroppedEvent".to_string(),
        payload: WamEventPayload {
            props,
            globals: BTreeMap::new(),
        },
    });
    let buf = encode_wam(&info).expect("encode_wam ok");
    assert_eq!(&buf[0..3], b"WAM");
    assert_eq!(buf[3], 5);
    assert_eq!(buf[4], 1);
    assert_eq!(u16::from_be_bytes([buf[5], buf[6]]), 7);
    assert_eq!(buf[7], 0);
    assert!(buf.len() > 8);
}

#[test]
fn test_usync_query_and_parse() {
    let query = USyncQuery::new()
        .with_device_protocol()
        .with_contact_protocol(Some("lid".to_string()))
        .with_status_protocol()
        .with_disappearing_mode_protocol()
        .with_lid_protocol()
        .with_username_protocol()
        .with_user(
            USyncUser::new()
                .with_id("15551234567@s.whatsapp.net")
                .with_phone("+15551234567"),
        );

    let iq = query.to_iq_node("tag-1");
    assert_eq!(iq.tag, "iq");
    assert_eq!(iq.attr("xmlns"), Some("usync"));

    let response = BinaryNode::new("iq")
        .with_attr("type", "result")
        .with_children(vec![BinaryNode::new("usync").with_children(vec![
            BinaryNode::new("result").with_children(vec![
                BinaryNode::new("status").with_attr("refresh", "3600"),
                BinaryNode::new("username").with_children(vec![BinaryNode::new("error")
                    .with_attr("code", "429")
                    .with_attr("text", "rate-overlimit")
                    .with_attr("backoff", "60")]),
            ]),
            BinaryNode::new("list").with_children(vec![BinaryNode::new("user")
                .with_attr("jid", "15551234567@s.whatsapp.net")
                .with_children(vec![
                    BinaryNode::new("contact").with_attr("type", "in"),
                    BinaryNode::new("status")
                        .with_attr("t", "1700000000")
                        .with_text("Hey there!"),
                    BinaryNode::new("disappearing_mode")
                        .with_attr("duration", "86400")
                        .with_attr("t", "1700000000"),
                    BinaryNode::new("lid").with_attr("val", "111222@lid"),
                    BinaryNode::new("username").with_bytes(b"alice".to_vec()),
                    BinaryNode::new("devices").with_children(vec![BinaryNode::new("device-list")
                        .with_children(vec![
                            BinaryNode::new("device")
                                .with_attr("id", "0")
                                .with_attr("key-index", "1"),
                            BinaryNode::new("device")
                                .with_attr("id", "2")
                                .with_attr("key-index", "3")
                                .with_attr("is_hosted", "true"),
                        ])]),
                ])]),
        ])]);

    let parsed = query.parse_usync_query_result(&response).unwrap().unwrap();
    assert_eq!(parsed.refresh.get("status"), Some(&3600));
    assert_eq!(parsed.errors.get("username").unwrap().code, 429);
    assert_eq!(parsed.list.len(), 1);
    let user = &parsed.list[0];
    assert_eq!(user["contact"], json!(true));
    assert_eq!(user["lid"], json!("111222@lid"));
    assert_eq!(user["username"], json!("alice"));
    assert_eq!(user["devices"]["deviceList"][1]["isHosted"], json!(true));
}

#[test]
fn test_crypto_primitives() {
    let a = Curve::generate_key_pair();
    let b = Curve::generate_key_pair();
    let s1 = Curve::shared_key(&a.private, &b.public).unwrap();
    let s2 = Curve::shared_key(&b.private, &a.public).unwrap();
    assert_eq!(s1, s2);

    let signer = Curve::generate_signing_key_pair();
    let msg = b"bugleys rust port test";
    let sig = Curve::sign(&signer.private, msg).unwrap();
    assert!(Curve::verify(&signer.public, msg, &sig));
    assert!(!Curve::verify(&signer.public, b"tampered", &sig));

    let key = random_bytes(32);
    let iv12 = random_bytes(12);
    let aad = b"aad-data";
    let ct = aes_encrypt_gcm(msg, &key, &iv12, aad).unwrap();
    assert_eq!(aes_decrypt_gcm(&ct, &key, &iv12, aad).unwrap(), msg);
    assert!(aes_decrypt_gcm(&ct, &key, &iv12, b"wrong-aad").is_err());

    let cbc = aes_encrypt(msg, &key).unwrap();
    assert_eq!(aes_decrypt(&cbc, &key).unwrap(), msg);

    let iv16 = random_bytes(16);
    let ctr = aes_encrypt_ctr(msg, &key, &iv16).unwrap();
    assert_eq!(aes_decrypt_ctr(&ctr, &key, &iv16).unwrap(), msg);

    assert_eq!(sha256(b"abc").len(), 32);
    assert_eq!(md5(b"abc").len(), 16);
    assert_eq!(hmac_sign(b"abc", b"key").len(), 32);
    assert_eq!(hkdf(b"ikm", 64, b"salt", b"info").unwrap().len(), 64);

    let derived = derive_pairing_code_key("ABCD1234", &[1u8; 32]);
    assert_eq!(derived.len(), 32);
}

#[test]
fn test_noise_transport_framing() {
    let eph = Curve::generate_key_pair();
    let mut client = NoiseHandler::new(eph.clone(), &NOISE_WA_HEADER, None);
    let mut server = NoiseHandler::new(eph, &NOISE_WA_HEADER, None);

    let iv = iv_for_counter(1);
    assert_eq!(iv[11], 1);

    let shared = random_bytes(32);
    client.mix_into_key(&shared).unwrap();
    server.mix_into_key(&shared).unwrap();
    client.finish_init().unwrap();
    server.finish_init_responder().unwrap();

    // Swap enc/dec conceptually by encrypting with client and decoding on a matching peer
    let stanza = BinaryNode::new("iq")
        .with_attr("id", "100")
        .with_attr("type", "get")
        .with_attr("to", S_WHATSAPP_NET);
    let encoded = encode_binary_node(&stanza).unwrap();
    let frame = client.encode_frame(&encoded).unwrap();
    // Skip the 4-byte WA header intro sent on first frame
    let body = &frame[4..];
    // Feed in two fragmented chunks
    let mid = body.len() / 2;
    assert!(server.decode_frame(&body[..mid]).unwrap().is_empty());
    let decoded_frames = server.decode_frame(&body[mid..]).unwrap();
    assert_eq!(decoded_frames.len(), 1);
    match &decoded_frames[0] {
        NoiseFrame::Node(n) => assert_eq!(n, &stanza),
        NoiseFrame::Raw(_) => panic!("expected decoded node"),
    }
}

#[test]
fn test_lt_hash_and_app_state_macs() {
    let lth = LtHashAntiTampering::anti_tampering();
    let zero = vec![0u8; LT_HASH_SIZE];
    let a = b"mutation-a".to_vec();
    let b = b"mutation-b".to_vec();

    let ab = lth.add(&zero, &[a.clone(), b.clone()]).unwrap();
    let ba = lth.add(&zero, &[b.clone(), a.clone()]).unwrap();
    assert_eq!(ab, ba);
    let back = lth.subtract(&ab, &[a, b]).unwrap();
    assert_eq!(back, zero);

    let keys = expand_app_state_keys(&[7u8; 32]).unwrap();
    let cmac = generate_content_mac(1, b"val", &[1, 2], &keys.value_mac_key);
    let smac = generate_snapshot_mac(&ab, 3, "regular", &keys.snapshot_mac_key);
    let pmac = generate_patch_mac(
        &smac,
        std::slice::from_ref(&cmac),
        3,
        "regular",
        &keys.patch_mac_key,
    );
    assert_eq!(cmac.len(), 32);
    assert_eq!(smac.len(), 32);
    assert_eq!(pmac.len(), 32);
}

#[test]
fn test_proto_wire_round_trip() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&varint_field(1, 300));
    buf.extend_from_slice(&string_field(2, "hello"));
    buf.extend_from_slice(&bytes_field(3, &[0xde, 0xad, 0xbe, 0xef]));

    let fields = read_fields(&buf).unwrap();
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[0].field, 1);
    assert_eq!(fields[0].value, WireValue::Varint(300));
    assert_eq!(fields[1].field, 2);
    assert_eq!(fields[1].value, WireValue::Bytes(b"hello"));
    assert_eq!(fields[2].field, 3);
    assert_eq!(fields[2].value, WireValue::Bytes(&[0xde, 0xad, 0xbe, 0xef]));
}

#[test]
fn test_message_secret_crypto() {
    let secret = random_bytes(32);
    let iv = random_bytes(12);
    let cand = AddonCandidate {
        original_sender: "111@s.whatsapp.net".to_string(),
        addon_sender: "222@s.whatsapp.net".to_string(),
    };
    let wrong = AddonCandidate {
        original_sender: "999@s.whatsapp.net".to_string(),
        addon_sender: "888@s.whatsapp.net".to_string(),
    };
    let enc = encrypt_addon(b"vote", &secret, &iv, "MSG1", &cand, "Poll Vote").unwrap();
    let dec = decrypt_addon(&enc, &iv, &secret, "MSG1", &[wrong, cand], "Poll Vote").unwrap();
    assert_eq!(dec.index, 1);
    assert_eq!(dec.plaintext, b"vote");

    let bot = BotMessageCandidate {
        msg_id: "MSG2".to_string(),
        target_sender: "111@s.whatsapp.net".to_string(),
        bot_jid: META_AI_BOT_JID.to_string(),
    };
    let enc_bot = encrypt_bot_message(b"ai reply", &secret, &iv, &bot).unwrap();
    let dec_bot = decrypt_bot_message(&enc_bot, &iv, &secret, &[bot]).unwrap();
    assert_eq!(dec_bot.plaintext, b"ai reply");
}

#[tokio::test]
async fn test_signal_lid_and_group_sender_keys() {
    let lid_store = LidMappingStore::default();
    lid_store.store_lid_pn_mappings(&[(
        "123456@lid".to_string(),
        "15559998888@s.whatsapp.net".to_string(),
    )]);
    assert_eq!(
        lid_store
            .get_lid_for_pn("15559998888:3@s.whatsapp.net")
            .as_deref(),
        Some("123456:3@lid")
    );
    assert_eq!(
        lid_store.get_pn_for_lid("123456:3@lid").as_deref(),
        Some("15559998888:3@s.whatsapp.net")
    );
    assert_eq!(
        jid_to_signal_protocol_address("15559998888:3@s.whatsapp.net"),
        "15559998888.3"
    );

    let name = SenderKeyName::new("120363@g.us", "15559998888", 0);
    let mut sender = GroupCipherStore::new();
    let mut receiver = GroupCipherStore::new();

    let dist = sender.create_distribution(&name);
    receiver.process_distribution(&name, &dist);

    let m0 = sender.encrypt(&name, b"first").unwrap();
    let m1 = sender.encrypt(&name, b"second").unwrap();
    // Out-of-order decryption verifies skipped key caching
    assert_eq!(receiver.decrypt(&name, &m1).unwrap(), b"second");
    assert_eq!(receiver.decrypt(&name, &m0).unwrap(), b"first");
}

#[tokio::test]
async fn test_utils_helpers_and_multi_file_auth() {
    assert_eq!(Browsers::mac_os("Chrome")[0], "Mac OS");
    assert_eq!(get_platform_id("chrome"), "1");
    assert_eq!(get_platform_id("safari"), "5");

    assert_eq!(
        default_reconnect_policy(ReconnectContext {
            status_code: Some(DisconnectReason::RestartRequired.code()),
            initiated_by: ReconnectInitiator::Remote,
            attempt: 1,
            is_logged_in: false,
        }),
        Some(0)
    );
    assert_eq!(
        default_reconnect_policy(ReconnectContext {
            status_code: Some(DisconnectReason::LoggedOut.code()),
            initiated_by: ReconnectInitiator::Remote,
            attempt: 1,
            is_logged_in: true,
        }),
        None
    );

    let msg_node = BinaryNode::new("message")
        .with_attr("id", "M1")
        .with_attr("from", "123@s.whatsapp.net")
        .with_attr("type", "text");
    let ack = build_ack_stanza(&msg_node, None, Some("999@s.whatsapp.net"));
    assert_eq!(ack.attr("class"), Some("message"));
    assert_eq!(ack.attr("from"), Some("999@s.whatsapp.net"));

    let padded = write_random_pad_max_16(b"hello");
    assert_eq!(unpad_random_max_16(&padded).unwrap(), b"hello");

    let reg = generate_registration_id();
    assert!((1..=16380).contains(&reg));
    assert!(generate_message_id().starts_with("3EB0"));
    assert!(generate_message_id_v2(Some("123@s.whatsapp.net")).starts_with("3EB0"));
    assert!(generate_md_tag_prefix().ends_with('-'));
    assert!(generate_participant_hash_v2(vec!["b".into(), "a".into()]).starts_with("2:"));
    assert_eq!(
        get_status_from_receipt_type(Some("read")),
        Some(bugleys::types::WAMessageStatus::Read)
    );
    assert!(!bytes_to_crockford(b"test").is_empty());

    let stream_err = BinaryNode::new("stream:error")
        .with_children(vec![
            BinaryNode::new("conflict").with_attr("type", "replaced")
        ]);
    assert_eq!(
        get_error_code_from_stream_error(&stream_err).status_code,
        DisconnectReason::ConnectionReplaced.code()
    );
    let stream_516 = BinaryNode::new("stream:error").with_attr("code", "516");
    assert_eq!(
        get_error_code_from_stream_error(&stream_516).status_code,
        DisconnectReason::LoggedOut.code()
    );

    let media_key = random_bytes(32);
    assert_eq!(
        get_media_keys(&media_key, "image")
            .unwrap()
            .cipher_key
            .len(),
        32
    );
    let enc = encrypt_media_payload(b"photo bytes", &media_key, "image").unwrap();
    let dec = decrypt_media_payload(&enc.media_enc, &media_key, "image").unwrap();
    assert_eq!(dec, b"photo bytes");

    assert!(is_regular_user("15551234567@s.whatsapp.net"));
    assert!(!is_regular_user("13135550002@c.us"));
    assert!(is_tc_token_expired(None));

    let retry = MessageRetryManager::new(3, 16);
    assert!(RetryReason::SignalErrorBadMac.is_mac_error());
    retry.add_recent_message("a@s.whatsapp.net", "1", json!({"text": "hi"}));
    assert_eq!(
        retry.get_recent_message("a@s.whatsapp.net", "1").unwrap()["text"],
        "hi"
    );
    assert_eq!(retry.increment_retry_count("1"), 1);

    let offline = OfflineNodeProcessor::new(2);
    offline.enqueue("message", msg_node.clone()).await;
    assert_eq!(offline.drain_batch().await.len(), 1);

    assert_eq!(fix_file_name("a/b\\c:d.json"), "a__b__c-d.json");
    let dir = tempfile::tempdir().unwrap();
    let state = MultiFileAuthState::open(dir.path()).await.unwrap();
    let orig_reg = state.creds.lock().await.registration_id;
    let reloaded = MultiFileAuthState::open(dir.path()).await.unwrap();
    assert_eq!(reloaded.creds.lock().await.registration_id, orig_reg);
}

#[test]
fn test_socket_builders_mex_and_cache() {
    let iq = build_w_mex_query(&json!({ "input": 1 }), "12345", "t1").unwrap();
    assert_eq!(iq.attr("xmlns"), Some("w:mex"));

    let ok_reply = BinaryNode::new("iq").with_children(vec![BinaryNode::new("result").with_bytes(
        serde_json::to_vec(&json!({ "data": { "xwa2_test": { "ok": true } } })).unwrap(),
    )]);
    let parsed = parse_w_mex_result(&ok_reply, Some("xwa2_test")).unwrap();
    assert_eq!(parsed["ok"], json!(true));

    let err_reply = BinaryNode::new("iq").with_children(vec![BinaryNode::new("result")
        .with_bytes(
            serde_json::to_vec(&json!({
                "errors": [{ "message": "boom", "extensions": { "error_code": 403 } }]
            }))
            .unwrap(),
        )]);
    assert_eq!(
        parse_w_mex_result(&err_reply, None)
            .unwrap_err()
            .status_code(),
        Some(403)
    );

    let grp_reply = BinaryNode::new("iq").with_children(vec![BinaryNode::new("group")
        .with_attr("id", "120363")
        .with_attr("subject", "Rustaceans")
        .with_children(vec![
            BinaryNode::new("announcement"),
            BinaryNode::new("participant")
                .with_attr("jid", "111@s.whatsapp.net")
                .with_attr("type", "superadmin"),
        ])]);
    let meta = extract_group_metadata(&grp_reply).unwrap();
    assert_eq!(meta.id, "120363@g.us");
    assert_eq!(meta.subject, "Rustaceans");
    assert_eq!(meta.announce, Some(true));
    assert_eq!(meta.participants.len(), 1);

    let create_iq = build_group_create_iq("t2", "Demo", &["1@s.whatsapp.net".to_string()]);
    assert!(get_binary_node_child(&create_iq, "create").is_some());
    assert_eq!(
        get_binary_node_child_string(
            &build_business_catalog_iq("t3", "1@s.whatsapp.net", 10, 100, 100),
            "product_catalog"
        ),
        None
    );
    assert!(build_community_link_group_iq("t4", "c@g.us", "g@g.us")
        .attr("to")
        .is_some());
    assert!(build_report_message_iq("t5", "M1", "1@s.whatsapp.net", "spam").is_ok());
    assert_eq!(
        build_presence_update_node(WAPresence::Recording, Some("1@s.whatsapp.net")).tag,
        "chatstate"
    );

    let cache = DeviceCache::new(60);
    cache.set(
        "123",
        vec![CachedDevice {
            user: "123".to_string(),
            device: 0,
            server: "s.whatsapp.net".to_string(),
        }],
    );
    assert_eq!(cache.get("123").unwrap().len(), 1);

    let sock = make_wa_socket(ConnectionConfig::default(), Some(init_auth_creds()));
    let _rx = sock.subscribe();
    assert!(sock.generate_message_tag().ends_with("-1"));
}

#[test]
fn test_validate_connection_cert_payload_and_pairing() {
    use bugleys::utils::validate_connection::{
        configure_successful_pairing, generate_login_payload, generate_registration_payload,
        verify_noise_certificate_chain, CertificateRoot,
    };

    let root = Curve::generate_signing_key_pair();
    let intermediate_key = Curve::generate_signing_key_pair();
    let server_static = Curve::generate_key_pair();

    let mut inter_details = Vec::new();
    inter_details.extend_from_slice(&varint_field(1, 10));
    inter_details.extend_from_slice(&varint_field(2, 0));
    inter_details.extend_from_slice(&bytes_field(3, &intermediate_key.public));
    let inter_sig = Curve::sign(&root.private, &inter_details).unwrap();
    let mut inter_cert = Vec::new();
    inter_cert.extend_from_slice(&bytes_field(1, &inter_details));
    inter_cert.extend_from_slice(&bytes_field(2, &inter_sig));

    let mut leaf_details = Vec::new();
    leaf_details.extend_from_slice(&varint_field(1, 20));
    leaf_details.extend_from_slice(&varint_field(2, 10));
    leaf_details.extend_from_slice(&bytes_field(3, &server_static.public));
    let leaf_sig = Curve::sign(&intermediate_key.private, &leaf_details).unwrap();
    let mut leaf_cert = Vec::new();
    leaf_cert.extend_from_slice(&bytes_field(1, &leaf_details));
    leaf_cert.extend_from_slice(&bytes_field(2, &leaf_sig));

    let mut chain = Vec::new();
    chain.extend_from_slice(&bytes_field(1, &leaf_cert));
    chain.extend_from_slice(&bytes_field(2, &inter_cert));

    let cert_root = CertificateRoot {
        public_key: &root.public,
        serial: 0,
    };
    assert!(verify_noise_certificate_chain(&chain, &server_static.public, cert_root).is_ok());

    let wrong_root = CertificateRoot {
        public_key: &root.public,
        serial: 0,
    };
    assert!(verify_noise_certificate_chain(&chain, &[0u8; 32], wrong_root).is_err());

    let creds = init_auth_creds();
    let cfg = ConnectionConfig::default();
    let login = generate_login_payload("15551234567:2@s.whatsapp.net", &cfg).unwrap();
    // Encoded by upstream generateLoginNode with protococktail 3.1058448691.0.
    assert_eq!(hex::encode(login), "088784b4f73918012a36080e120b080210b8171883ecbbf9031a0330303022033030302a03302e313a074465736b746f704203302e3150005a02656e620255533202200060016801900102880201c80200");
    let reg = generate_registration_payload(&creds, &cfg);
    let props = hex::decode("0a064d6163204f531206080a100f1807180120012a171880502001300038014001480150015801600170017801").unwrap();
    assert!(reg.windows(props.len()).any(|window| window == props));

    // Simulate pair-success stanza
    let adv_key = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &creds.adv_secret_key,
    )
    .unwrap();
    let acct_signer = Curve::generate_signing_key_pair();
    let device_details = varint_field(3, 27);
    let mut acct_msg = Vec::new();
    acct_msg.extend_from_slice(WA_ADV_ACCOUNT_SIG_PREFIX);
    acct_msg.extend_from_slice(&device_details);
    acct_msg.extend_from_slice(&creds.signed_identity_key.public);
    let acct_sig = Curve::sign(&acct_signer.private, &acct_msg).unwrap();

    let mut details = Vec::new();
    details.extend_from_slice(&bytes_field(1, &device_details));
    details.extend_from_slice(&bytes_field(2, &acct_signer.public));
    details.extend_from_slice(&bytes_field(3, &acct_sig));
    let hmac = hmac_sign(&details, &adv_key);

    let mut dev_id_hmac = Vec::new();
    dev_id_hmac.extend_from_slice(&bytes_field(1, &details));
    dev_id_hmac.extend_from_slice(&bytes_field(2, &hmac));

    let pair_stanza = BinaryNode::new("iq")
        .with_attr("id", "pair-1")
        .with_children(vec![BinaryNode::new("pair-success").with_children(vec![
            BinaryNode::new("device-identity").with_bytes(dev_id_hmac),
            BinaryNode::new("device")
                .with_attr("jid", "15551234567:2@s.whatsapp.net")
                .with_attr("lid", "999888:2@lid"),
            BinaryNode::new("platform").with_attr("name", "android"),
        ])]);

    let res = configure_successful_pairing(
        &pair_stanza,
        &creds.adv_secret_key,
        &creds.signed_identity_key,
    )
    .unwrap();
    assert_eq!(res.jid, "15551234567:2@s.whatsapp.net");
    assert_eq!(res.lid.as_deref(), Some("999888:2@lid"));
    assert_eq!(res.reply.attr("id"), Some("pair-1"));
    let sign = bugleys::wa_binary::get_binary_node_child(&res.reply, "pair-device-sign").unwrap();
    let identity = bugleys::wa_binary::get_binary_node_child(sign, "device-identity").unwrap();
    assert_eq!(identity.attr("key-index"), Some("27"));
}

#[test]
fn test_double_ratchet_1to1_session() {
    use bugleys::signal::{DoubleRatchetSession, PreKeyBundle, SessionStore, SignalCiphertextType};

    let alice_id = Curve::generate_key_pair();
    let bob_id = Curve::generate_key_pair();
    let bob_spk = Curve::generate_key_pair();
    let bob_opk = Curve::generate_key_pair();

    let bundle = PreKeyBundle {
        registration_id: 42,
        identity_key: bob_id.public.clone(),
        signed_pre_key_id: 1,
        signed_pre_key: bob_spk.public.clone(),
        signed_pre_key_signature: Curve::sign(
            &bob_id.private,
            &bugleys::utils::crypto::generate_signal_pub_key(&bob_spk.public),
        )
        .unwrap(),
        pre_key_id: Some(7),
        pre_key: Some(bob_opk.public.clone()),
    };

    let mut invalid = bundle.clone();
    invalid.signed_pre_key_signature[0] ^= 1;
    assert!(DoubleRatchetSession::init_outgoing(&alice_id, &invalid).is_err());
    let mut alice = DoubleRatchetSession::init_outgoing(&alice_id, &bundle).unwrap();
    let c0 = alice.encrypt(b"hello bob 0").unwrap();
    let c1 = alice.encrypt(b"hello bob 1").unwrap();
    assert_eq!(c0.message_type, SignalCiphertextType::PreKey);

    let mut bob = DoubleRatchetSession::init_incoming(
        &bob_id,
        &bob_spk,
        Some(&bob_opk),
        c0.identity_key.as_ref().unwrap(),
        c0.base_key.as_ref().unwrap(),
    )
    .unwrap();

    // Out-of-order delivery across skipped keys
    assert_eq!(bob.decrypt(&c1).unwrap(), b"hello bob 1");
    assert_eq!(bob.decrypt(&c0).unwrap(), b"hello bob 0");

    // DH ratchet turn: Bob replies to Alice
    let reply = bob.encrypt(b"hi alice!").unwrap();
    assert_eq!(alice.decrypt(&reply).unwrap(), b"hi alice!");

    // Tampered MAC fails
    let mut bad = alice.encrypt(b"secret").unwrap();
    bad.mac[0] ^= 0xff;
    assert!(bob.decrypt(&bad).is_err());
    bad.mac[0] ^= 0xff;
    assert_eq!(bob.decrypt(&bad).unwrap(), b"secret");
    assert!(bob.decrypt(&bad).is_err());

    let mut store = SessionStore::new();
    store.insert("111.0", alice);
    assert!(store.migrate_session("111.0", "222.0"));
    assert!(store.get("222.0").is_some());
}

#[tokio::test]
async fn test_event_buffer_app_state_locks_prekeys_and_decode() {
    use bugleys::types::Chat;
    use bugleys::utils::app_state::{
        decode_mutation_value, encode_app_state_patch, AppStateMutation, SyncOperation,
    };
    use bugleys::utils::decode_wa_message::{decode_message_envelope, MessageEncType};
    use bugleys::utils::event_buffer::EventBuffer;
    use bugleys::utils::lock_manager::LockManager;
    use bugleys::utils::message_secret_store::{MessageSecretStore, StoredMessageSecret};
    use bugleys::utils::pre_key_manager::PreKeyManager;
    use bugleys::utils::reporting_utils::{build_reporting_node, derive_reporting_token};
    use bugleys::utils::wa_web_version::parse_wa_web_version;

    // EventBuffer nested buffer/flush + delete overrides upsert
    let mut eb = EventBuffer::new();
    eb.buffer();
    eb.buffer();
    eb.upsert_chat(Chat {
        id: "1@s.whatsapp.net".to_string(),
        name: Some("Alice".to_string()),
        conversation_timestamp: None,
        unread_count: None,
        read_only: None,
        archived: None,
        pinned: None,
        mute_end_time: None,
        ephemeral_expiration: None,
    });
    eb.delete_chat("1@s.whatsapp.net");
    assert!(eb.flush(false).is_none());
    let flushed = eb.flush(false).unwrap();
    assert!(flushed.chats_upsert.is_empty());
    assert!(flushed.chats_delete.contains("1@s.whatsapp.net"));

    // LockManager
    let lm = LockManager::new();
    let val = lm
        .with_locks(vec!["b".into(), "a".into(), "b".into()], || async { 42 })
        .await;
    assert_eq!(val, 42);

    // PreKeyManager
    let mut pkm = PreKeyManager::new(1);
    assert!(PreKeyManager::needs_upload(3));
    let keys = pkm.generate_pre_keys(4);
    assert_eq!(keys.len(), 4);
    assert!(pkm.take_pre_key(2).is_some());

    // AppState patch encode/decode + MAC check
    let key_data = random_bytes(32);
    let zero = vec![0u8; LT_HASH_SIZE];
    let patch = encode_app_state_patch(
        "regular",
        1,
        &zero,
        &key_data,
        &[AppStateMutation {
            operation: SyncOperation::Set,
            index: b"[\"archive\",\"1@s.whatsapp.net\"]".to_vec(),
            value_plaintext: b"archived-payload".to_vec(),
            key_id: vec![1, 2],
        }],
    )
    .unwrap();
    assert_eq!(patch.mutations.len(), 1);
    assert_eq!(
        decode_mutation_value(&patch.mutations[0], &key_data).unwrap(),
        b"archived-payload"
    );

    // MessageSecretStore
    let mss = MessageSecretStore::new(4);
    mss.put(StoredMessageSecret {
        secret: vec![9u8; 32],
        sender_jid: "1@s.whatsapp.net".to_string(),
        remote_jid: "g@g.us".to_string(),
        message_id: "M1".to_string(),
    });
    assert!(mss.get("g@g.us", "M1").is_some());

    // Decode message envelope
    let stanza = BinaryNode::new("message")
        .with_attr("id", "MSG123")
        .with_attr("from", "120363@g.us")
        .with_attr("participant", "111@lid")
        .with_attr("participant_pn", "15551234567@s.whatsapp.net")
        .with_attr("t", "1700000000")
        .with_children(vec![BinaryNode::new("enc")
            .with_attr("type", "skmsg")
            .with_bytes(b"cipher".to_vec())]);
    let env = decode_message_envelope(&stanza, "999@s.whatsapp.net", None).unwrap();
    assert!(env.is_group);
    assert_eq!(env.addressing.addressing_mode, "lid");
    assert_eq!(
        env.addressing.sender_alt.as_deref(),
        Some("15551234567@s.whatsapp.net")
    );
    assert_eq!(env.enc_payloads[0].enc_type, MessageEncType::SkMsg);

    // Reporting token & node
    let rtok = derive_reporting_token(
        &[5u8; 32],
        "M1",
        "1@s.whatsapp.net",
        "2@s.whatsapp.net",
        b"msg",
    )
    .unwrap();
    assert_eq!(rtok.len(), 16);
    assert_eq!(build_reporting_node(&rtok, 2).tag, "reporting");

    // WA Web version parser
    assert_eq!(
        parse_wa_web_version(r#"{"client_revision":1060042243}"#),
        Some([2, 3000, 1060042243])
    );
}

#[test]
fn test_mex_argo_messages_send_and_recv() {
    use bugleys::socket::{
        build_fetch_prekeys_iq, build_receipt_node, build_refresh_media_conn_iq,
        build_relay_message_stanza, build_retry_receipt_node, classify_incoming_node,
        decode_mex_argo, is_binary_argo_payload, parse_call_event, parse_media_conn_response,
        ArgoReader, IncomingStanzaKind,
    };

    assert!(!is_binary_argo_payload(b"{\"data\":{}}"));
    assert!(is_binary_argo_payload(&[0x04, 0x01, 0x02]));

    let mut r = ArgoReader::new(&[0x04, 0x01, 0x02]);
    let h = r.read_header().unwrap();
    assert!(h.out_of_band_field_errors);
    assert_eq!(r.read_label().unwrap(), -1); // ZigZag(1) == -1
    let env = decode_mex_argo(&[0x04, 0x00]).unwrap();
    assert!(env.has_envelope);

    assert_eq!(build_refresh_media_conn_iq("t1").attr("xmlns"), Some("w:m"));
    let mc_reply = BinaryNode::new("iq").with_children(vec![BinaryNode::new("media_conn")
        .with_attr("auth", "tok")
        .with_attr("ttl", "300")
        .with_children(vec![BinaryNode::new("host")
            .with_attr("hostname", "mmg.whatsapp.net")
            .with_attr("maxContentLengthBytes", "67108864")])]);
    let mc = parse_media_conn_response(&mc_reply).unwrap();
    assert_eq!(mc.hosts[0].hostname, "mmg.whatsapp.net");

    let receipt = build_receipt_node(
        "1@s.whatsapp.net",
        &["M1".into(), "M2".into()],
        Some("read"),
        None,
    );
    assert_eq!(receipt.attr("type"), Some("read"));
    assert!(get_binary_node_child(&receipt, "list").is_some());

    assert_eq!(
        build_fetch_prekeys_iq("t2", &["1@s.whatsapp.net".into()]).attr("xmlns"),
        Some("encrypt")
    );
    let relay = build_relay_message_stanza("M3", "1@s.whatsapp.net", "text", vec![]);
    assert_eq!(classify_incoming_node(&relay), IncomingStanzaKind::Message);

    let retry = build_retry_receipt_node("M3", "1@s.whatsapp.net", None, 2, 1700000000, 12345);
    assert_eq!(retry.attr("type"), Some("retry"));

    let call_node = BinaryNode::new("call")
        .with_attr("from", "1@s.whatsapp.net")
        .with_attr("t", "1700000000")
        .with_children(vec![BinaryNode::new("offer")
            .with_attr("call-id", "CALL1")
            .with_attr("video", "1")]);
    let call_ev = parse_call_event(&call_node).unwrap();
    assert_eq!(call_ev.status, "offer");
    assert_eq!(call_ev.is_video, Some(true));
}

#[tokio::test]
async fn test_handshake_wire_argo_recursive_and_socket_dispatch() {
    use bugleys::socket::{
        decode_mex_argo, decode_server_hello, encode_client_finish, encode_client_hello,
        FLAG_SELF_DESCRIBING,
    };
    use bugleys::types::BaileysEvent;

    // HandshakeMessage wire helpers
    let ch = encode_client_hello(&[1u8; 32]);
    assert!(!ch.is_empty());
    let cf = encode_client_finish(&[2u8; 32], &[3u8; 48]);
    assert!(!cf.is_empty());

    let mut sh_inner = Vec::new();
    sh_inner.extend_from_slice(&bytes_field(1, &[4u8; 32]));
    sh_inner.extend_from_slice(&bytes_field(2, &[5u8; 48]));
    sh_inner.extend_from_slice(&bytes_field(3, &[6u8; 64]));
    let sh_msg = bytes_field(3, &sh_inner);
    let parsed_sh = decode_server_hello(&sh_msg).unwrap();
    assert_eq!(parsed_sh.ephemeral, vec![4u8; 32]);
    assert_eq!(parsed_sh.static_encrypted, vec![5u8; 48]);
    assert_eq!(parsed_sh.payload_encrypted, vec![6u8; 64]);

    // Self-describing Argo object: { "data": { "ok": true } }
    // ZigZag: DESC_OBJECT(2)=4, DESC_TRUE(1)=2
    let mut argo = vec![FLAG_SELF_DESCRIBING];
    argo.push(4); // DESC_OBJECT
    argo.push(1); // 1 key
    argo.push(4); // len("data")
    argo.extend_from_slice(b"data");
    argo.push(4); // DESC_OBJECT
    argo.push(1); // 1 key
    argo.push(2); // len("ok")
    argo.extend_from_slice(b"ok");
    argo.push(2); // DESC_TRUE
    let env = decode_mex_argo(&argo).unwrap();
    assert_eq!(env.data["ok"], json!(true));
    let reply = BinaryNode::new("iq").with_children(vec![BinaryNode::new("result")
        .with_attr("format", "argo")
        .with_bytes(argo)]);
    assert_eq!(parse_w_mex_result(&reply, Some("ok")).unwrap(), json!(true));

    // WASocket incoming node dispatch: QR ref, call, stream:error
    let sock = make_wa_socket(ConnectionConfig::default(), Some(init_auth_creds()));
    let mut rx = sock.subscribe();

    let qr_node = BinaryNode::new("iq")
        .with_children(vec![BinaryNode::new("pair-device").with_children(vec![
            BinaryNode::new("ref").with_bytes(b"qr-ref-token".to_vec()),
        ])]);
    assert!(sock.handle_incoming_node(qr_node).await.is_none());
    match rx.recv().await.unwrap() {
        BaileysEvent::ConnectionUpdate(u) => assert!(u.qr.as_deref().is_some_and(|qr| qr
            .starts_with("https://wa.me/settings/linked_devices#qr-ref-token,")
            && qr.ends_with(",1")
            && qr.split(',').count() == 5)),
        other => panic!("unexpected event: {other:?}"),
    }

    let call_node = BinaryNode::new("call")
        .with_attr("from", "15551234567@s.whatsapp.net")
        .with_attr("t", "1700000000")
        .with_children(vec![BinaryNode::new("offer").with_attr("call-id", "C1")]);
    assert!(sock.handle_incoming_node(call_node).await.is_none());
    match rx.recv().await.unwrap() {
        BaileysEvent::Call(events) => assert_eq!(events[0].id, "C1"),
        other => panic!("unexpected event: {other:?}"),
    }

    let err_node = BinaryNode::new("stream:error").with_attr("code", "515");
    assert!(sock.handle_incoming_node(err_node).await.is_none());
    match rx.recv().await.unwrap() {
        BaileysEvent::ConnectionUpdate(u) => {
            assert_eq!(
                u.status_code,
                Some(DisconnectReason::RestartRequired.code())
            );
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

#[tokio::test]
async fn test_sqlite_auth_history_and_argo_backrefs() {
    use bugleys::socket::{ArgoBlockTable, BACKREF_BASE};
    use bugleys::utils::history::{decrypt_and_inflate_history, decrypt_group_history};
    use bugleys::utils::use_sqlite_auth_state::SqliteAuthState;

    // SqliteAuthState CRUD + persistence across reopen
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("auth.db");
    let state = SqliteAuthState::open(&db_path).unwrap();
    let reg_id = state.creds.lock().await.registration_id;
    state
        .set_key("session", "15551234567.0", &json!({"v": 1}))
        .unwrap();
    state
        .set_key("session", "15559998888.0", &json!({"v": 2}))
        .unwrap();
    assert_eq!(state.list_ids("session").unwrap().len(), 2);
    assert_eq!(
        state
            .get_key::<serde_json::Value>("session", "15551234567.0")
            .unwrap()
            .unwrap()["v"],
        json!(1)
    );
    state.remove_key("session", "15559998888.0").unwrap();
    assert_eq!(state.list_ids("session").unwrap().len(), 1);
    drop(state);

    let reopened = SqliteAuthState::open(&db_path).unwrap();
    assert_eq!(reopened.creds.lock().await.registration_id, reg_id);
    assert_eq!(reopened.list_ids("session").unwrap(), vec!["15551234567.0"]);

    // History sync encrypt -> deflate -> decrypt -> inflate
    let media_key = random_bytes(32);
    let mut enc_z = ZlibEncoder::new(Vec::new(), Compression::default());
    enc_z.write_all(b"history-sync-bytes").unwrap();
    let deflated = enc_z.finish().unwrap();
    let enc_hist = encrypt_media_payload(&deflated, &media_key, "md-msg-hist").unwrap();
    assert_eq!(
        decrypt_and_inflate_history(&enc_hist.media_enc, &media_key).unwrap(),
        b"history-sync-bytes"
    );

    let enc_grp = encrypt_media_payload(b"group-hist-bytes", &media_key, "group-history").unwrap();
    assert_eq!(
        decrypt_group_history(&enc_grp.media_enc, &media_key).unwrap(),
        b"group-hist-bytes"
    );

    // ArgoBlockTable backrefs
    let mut table = ArgoBlockTable::new();
    let ref0 = table.push(b"alpha".to_vec());
    let ref1 = table.push(b"beta".to_vec());
    assert_eq!(ref0, BACKREF_BASE);
    assert_eq!(ref1, BACKREF_BASE - 1);
    assert_eq!(table.resolve(ref0), Some(b"alpha".as_slice()));
    assert_eq!(table.resolve(ref1), Some(b"beta".as_slice()));
    assert_eq!(table.resolve(0), None);
}

#[test]
fn test_full_wa_wap_dict_mex_catalog_and_xeddsa() {
    use bugleys::socket::{get_mex_query_id, MEX_OPERATIONS};
    use bugleys::utils::xeddsa::{xeddsa_sign, xeddsa_verify};
    use bugleys::wa_binary::WAP_DICT;

    // Exact protococktail WAWapDict v3 counts
    assert_eq!(WAP_DICT.dict_version, 3);
    assert_eq!(WAP_DICT.single_byte_tokens.len(), 236); // '' + 235 tokens
    assert_eq!(WAP_DICT.double_byte_tokens.len(), 4);
    for d in &WAP_DICT.double_byte_tokens {
        assert_eq!(d.len(), 256);
    }
    assert!(WAP_DICT.token_map.contains_key("s.whatsapp.net"));
    assert!(WAP_DICT.token_map.contains_key("iq"));

    // MEX GraphQL catalog loaded from assets/mex_queries.json
    assert!(MEX_OPERATIONS.len() > 100);
    assert!(get_mex_query_id("WABizAIGDriveListFilesDocumentMutation").is_some());

    // Pure-Rust XEdDSA sign & verify using X25519 keypairs
    let kp = Curve::generate_key_pair();
    let other = Curve::generate_key_pair();
    let msg = b"signal xeddsa test message over curve25519";
    let sig = xeddsa_sign(&kp.private, msg).unwrap();
    assert!(xeddsa_verify(&kp.public, msg, &sig));
    assert!(!xeddsa_verify(&kp.public, b"tampered", &sig));
    assert!(!xeddsa_verify(&other.public, msg, &sig));

    // Also accepts 33-byte 0x05-prefixed Signal public key
    let mut prefixed = vec![5u8];
    prefixed.extend_from_slice(&kp.public);
    assert!(xeddsa_verify(&prefixed, msg, &sig));
}

#[test]
fn verifies_baileys_core_signature() {
    let public =
        hex::decode("053263570b043ddd3652950373dd2a3b51f3805e631ebbf834a029c82a496fb804").unwrap();
    let signature = hex::decode("3e8ebed89228ba6b27e3959cd838332c4d061bd4e2ead1a7fa2cec2dfa682354fce8ec906051b6925edc8bf71c206d1992ebc0eb5f33d6d4007c6f6d1508560b").unwrap();
    assert!(Curve::verify(
        &public,
        b"bugleys-rs interoperability",
        &signature
    ));
    assert!(!Curve::verify(&public, b"other", &signature));
}

#[test]
fn rejects_oversized_protobuf_lengths() {
    let mut bytes = vec![10];
    bytes.extend(bugleys::utils::proto_wire::encode_varint(u64::MAX));
    assert!(bugleys::utils::proto_wire::read_fields(&bytes).is_err());
}

#[tokio::test]
async fn test_pairing_code_flow_and_post_login_handlers() {
    use bugleys::types::{BaileysEvent, Contact};
    use bugleys::utils::browser_utils::{get_pairing_code_platform, Browsers};
    use bugleys::utils::crypto::aes_decrypt_gcm;
    use bugleys::utils::pairing_code::{
        build_companion_hello_iq, decipher_link_public_key, generate_pairing_key,
    };
    use bugleys::wa_binary::{get_binary_node_child_buffer, get_binary_node_child_string};

    // Platform mapping
    let p = get_pairing_code_platform(&Browsers::mac_os("Chrome"));
    assert_eq!(p.id, "1");
    assert_eq!(p.display, "Chrome (Mac OS)");
    let custom = get_pairing_code_platform(&["CustomOS".into(), "MyApp".into(), "1.0".into()]);
    assert_eq!(custom.display, "Chrome (Mac OS)");

    // Pairing key wrap & unwrap round-trip
    let primary_ephemeral = Curve::generate_key_pair();
    let wrapped = generate_pairing_key("BUGLEYSS", &primary_ephemeral.public).unwrap();
    assert_eq!(wrapped.len(), 80);
    let unwrapped = decipher_link_public_key(&wrapped, "BUGLEYSS").unwrap();
    assert_eq!(unwrapped, primary_ephemeral.public);

    // companion_hello IQ structure
    let mut creds = init_auth_creds();
    creds.pairing_code = Some("BUGLEYSS".to_string());
    creds.me = Some(Contact {
        id: "50412345678@s.whatsapp.net".to_string(),
        lid: None,
        phone_number: None,
        name: Some("~".to_string()),
        notify: None,
        verified_name: None,
        img_url: None,
        status: None,
    });
    let hello = build_companion_hello_iq(
        "tag-1",
        "50412345678@s.whatsapp.net",
        "BUGLEYSS",
        &creds,
        &Browsers::mac_os("Chrome"),
    )
    .unwrap();
    assert_eq!(hello.attr("xmlns"), Some("md"));
    let reg = get_binary_node_child(&hello, "link_code_companion_reg").unwrap();
    assert_eq!(reg.attr("stage"), Some("companion_hello"));
    assert_eq!(
        get_binary_node_child_string(reg, "companion_platform_display").as_deref(),
        Some("Chrome (Mac OS)")
    );

    // Full primary_hello -> companion_finish dispatch on WASocket
    let sock = make_wa_socket(ConnectionConfig::default(), Some(creds.clone()));
    let mut rx = sock.subscribe();

    let primary_identity = Curve::generate_key_pair();
    let wrapped_primary = generate_pairing_key("BUGLEYSS", &primary_ephemeral.public).unwrap();
    let primary_hello = BinaryNode::new("notification")
        .with_attr("id", "notif-1")
        .with_attr("from", S_WHATSAPP_NET)
        .with_attr("type", "link_code_companion_reg")
        .with_children(vec![BinaryNode::new("link_code_companion_reg")
            .with_attr("stage", "primary_hello")
            .with_children(vec![
                BinaryNode::new("link_code_pairing_ref").with_bytes(b"ref-bytes".to_vec()),
                BinaryNode::new("primary_identity_pub")
                    .with_bytes(primary_identity.public.clone()),
                BinaryNode::new("link_code_pairing_wrapped_primary_ephemeral_pub")
                    .with_bytes(wrapped_primary),
            ])]);

    let replies = sock.handle_incoming_node_replies(primary_hello).await;
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0].tag, "ack");
    assert_eq!(replies[1].tag, "iq");
    let finish_reg = get_binary_node_child(&replies[1], "link_code_companion_reg").unwrap();
    assert_eq!(finish_reg.attr("stage"), Some("companion_finish"));
    let bundle =
        get_binary_node_child_buffer(finish_reg, "link_code_pairing_wrapped_key_bundle").unwrap();
    assert!(bundle.len() > 32 + 12 + 16);

    // Primary device can decrypt the wrapped key bundle using the shared secret
    let salt = &bundle[0..32];
    let iv = &bundle[32..44];
    let ct = &bundle[44..];
    let shared =
        Curve::shared_key(&primary_ephemeral.private, &creds.pairing_ephemeral_key_pair.public)
            .unwrap();
    let key = hkdf(
        &shared,
        32,
        salt,
        b"link_code_pairing_key_bundle_encryption_key",
    )
    .unwrap();
    let plain = aes_decrypt_gcm(ct, &key, iv, &[]).unwrap();
    assert_eq!(&plain[..32], creds.signed_identity_key.public.as_slice());
    assert_eq!(&plain[32..64], primary_identity.public.as_slice());
    assert!(sock.creds.lock().await.registered);
    matches!(rx.recv().await.unwrap(), BaileysEvent::CredsUpdate);

    // CB:success emits connection=open
    let success_replies = sock
        .handle_incoming_node_replies(BinaryNode::new("success"))
        .await;
    assert!(success_replies.is_empty());
    match rx.recv().await.unwrap() {
        BaileysEvent::ConnectionUpdate(u) => assert_eq!(u.connection.as_deref(), Some("open")),
        other => panic!("unexpected event: {other:?}"),
    }

    // CB:ib edge_routing + offline_preview + offline
    let ib_edge = BinaryNode::new("ib").with_children(vec![BinaryNode::new("edge_routing")
        .with_children(vec![
            BinaryNode::new("routing_info").with_bytes(vec![1, 2, 3, 4])
        ])]);
    sock.handle_incoming_node_replies(ib_edge).await;
    assert_eq!(
        sock.creds.lock().await.routing_info.as_deref(),
        Some(&[1, 2, 3, 4][..])
    );

    let ib_preview = BinaryNode::new("ib").with_children(vec![BinaryNode::new("offline_preview")]);
    let batch_replies = sock.handle_incoming_node_replies(ib_preview).await;
    assert_eq!(batch_replies.len(), 1);
    assert!(get_binary_node_child(&batch_replies[0], "offline_batch").is_some());
}

#[tokio::test]
async fn test_signal_v3_wire_proto_message_and_e2e_socket_flow() {
    use bugleys::proto::{
        DeviceSentMessage, ExtendedTextMessage, FutureProofMessage, ImageMessage, Message,
        ProtoMessageKey, ReactionMessage, SenderKeyDistributionMessageProto, WebMessageInfo,
    };
    use bugleys::signal::{
        encode_sender_key_distribution_wire, parse_e2e_session_bundles, DoubleRatchetSession,
        GroupCipherStore, PreKeyBundle, SenderKeyName,
    };
    use bugleys::types::{BaileysEvent, Contact};
    use bugleys::utils::generics::encode_big_endian;
    use bugleys::utils::messages_media::build_media_upload_url;

    // 1. proto::Message & WebMessageInfo round-trip + normalize() + is_view_once()
    let inner = Message {
        image_message: Some(ImageMessage {
            url: Some("https://mmg.whatsapp.net/o1/test".into()),
            mimetype: Some("image/jpeg".into()),
            caption: Some("hello".into()),
            view_once: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    };
    let wrapped = Message {
        ephemeral_message: Some(FutureProofMessage {
            message: Some(Box::new(inner.clone())),
        }),
        ..Default::default()
    };
    let decoded_wrapped = Message::decode(&wrapped.encode()).unwrap();
    assert_eq!(decoded_wrapped, wrapped);
    assert!(decoded_wrapped.is_view_once());
    assert_eq!(decoded_wrapped.normalize(), &inner);

    let ext = Message {
        extended_text_message: Some(ExtendedTextMessage {
            text: Some("hola mundo".into()),
            title: Some("titulo".into()),
            ..Default::default()
        }),
        reaction_message: Some(ReactionMessage {
            key: Some(ProtoMessageKey {
                remote_jid: Some("1@s.whatsapp.net".into()),
                from_me: Some(false),
                id: Some("M1".into()),
                participant: None,
            }),
            text: Some("🔥".into()),
            sender_timestamp_ms: Some(1700000000000),
        }),
        ..Default::default()
    };
    assert_eq!(
        Message::decode(&ext.encode()).unwrap().extract_text(),
        Some("hola mundo")
    );

    let wmi = WebMessageInfo {
        key: ProtoMessageKey {
            remote_jid: Some("1@s.whatsapp.net".into()),
            from_me: Some(true),
            id: Some("ID1".into()),
            participant: None,
        },
        message: Some(Message::text("ping")),
        message_timestamp: Some(1700000000),
        status: Some(2),
        participant: None,
        push_name: Some("Alice".into()),
    };
    assert_eq!(WebMessageInfo::decode(&wmi.encode()).unwrap(), wmi);

    // 2. parse_e2e_session_bundles from encrypt IQ reply
    let mut bob_creds = init_auth_creds();
    bob_creds.me = Some(Contact {
        id: "50422222222@s.whatsapp.net".into(),
        lid: None,
        phone_number: None,
        name: Some("Bob".into()),
        notify: None,
        verified_name: None,
        img_url: None,
        status: None,
    });
    let bob_sock = make_wa_socket(ConnectionConfig::default(), Some(bob_creds.clone()));
    let mut bob_rx = bob_sock.subscribe();
    let bob_opk = Curve::generate_key_pair();
    bob_sock
        .pre_key_manager
        .lock()
        .await
        .pre_keys
        .insert(9, bob_opk.clone());

    let encrypt_reply = BinaryNode::new("iq").with_children(vec![BinaryNode::new("list")
        .with_children(vec![BinaryNode::new("user")
            .with_attr("jid", "50422222222@s.whatsapp.net")
            .with_children(vec![
                BinaryNode::new("registration")
                    .with_bytes(encode_big_endian(u64::from(bob_creds.registration_id), 4)),
                BinaryNode::new("type").with_bytes(KEY_BUNDLE_TYPE.to_vec()),
                BinaryNode::new("identity").with_bytes(bob_creds.signed_identity_key.public.clone()),
                BinaryNode::new("skey").with_children(vec![
                    BinaryNode::new("id")
                        .with_bytes(encode_big_endian(u64::from(bob_creds.signed_pre_key.key_id), 3)),
                    BinaryNode::new("value")
                        .with_bytes(bob_creds.signed_pre_key.key_pair.public.clone()),
                    BinaryNode::new("signature")
                        .with_bytes(bob_creds.signed_pre_key.signature.clone()),
                ]),
                BinaryNode::new("key").with_children(vec![
                    BinaryNode::new("id").with_bytes(encode_big_endian(9, 3)),
                    BinaryNode::new("value").with_bytes(bob_opk.public.clone()),
                ]),
            ])])]);

    let bundles = parse_e2e_session_bundles(&encrypt_reply).unwrap();
    assert_eq!(bundles.len(), 1);
    let (_, bundle): &(String, PreKeyBundle) = &bundles[0];

    // 3. Alice initiates Signal v3 pkmsg -> Bob's WASocket decrypts it and emits MessagesUpsert + ACK
    let alice_creds = init_auth_creds();
    let mut alice_sess =
        DoubleRatchetSession::init_outgoing(&alice_creds.signed_identity_key, bundle).unwrap();

    // Alice also sends a group SenderKeyDistributionMessage inside her first pkmsg!
    let mut alice_group = GroupCipherStore::new();
    let grp_name = SenderKeyName::new("120363999@g.us", "50411111111", 0);
    let dist = alice_group.create_distribution(&grp_name);
    let dist_wire = encode_sender_key_distribution_wire(&dist);

    let msg1 = Message {
        conversation: Some("hola bob desde rust!".into()),
        sender_key_distribution_message: Some(SenderKeyDistributionMessageProto {
            group_id: Some("120363999@g.us".into()),
            axolotl_sender_key_distribution_message: Some(dist_wire),
        }),
        ..Default::default()
    };
    let padded1 = write_random_pad_max_16(&msg1.encode());
    let (enc_type, pkmsg_wire) = alice_sess
        .encrypt_wire(
            &padded1,
            &alice_creds.signed_identity_key.public,
            alice_creds.registration_id,
        )
        .unwrap();
    assert_eq!(enc_type, "pkmsg");

    let incoming_pkmsg = BinaryNode::new("message")
        .with_attr("id", "MSG-PK-1")
        .with_attr("from", "50411111111@s.whatsapp.net")
        .with_attr("t", "1700000100")
        .with_attr("notify", "Alice")
        .with_children(vec![BinaryNode::new("enc")
            .with_attr("v", "2")
            .with_attr("type", "pkmsg")
            .with_bytes(pkmsg_wire)]);

    let replies = bob_sock.handle_incoming_node_replies(incoming_pkmsg).await;
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0].tag, "ack");
    assert_eq!(replies[1].tag, "receipt");
    match bob_rx.recv().await.unwrap() {
        BaileysEvent::MessagesUpsert { messages, .. } => {
            assert_eq!(messages[0]["key"]["remoteJid"], json!("50411111111@s.whatsapp.net"));
            assert_eq!(messages[0]["key"]["fromMe"], json!(false));
            assert_eq!(messages[0]["key"]["id"], json!("MSG-PK-1"));
            assert_eq!(messages[0]["messageTimestamp"], json!(1700000100));
            assert_eq!(messages[0]["message"]["conversation"], json!("hola bob desde rust!"));
            // Ensure no null fields pollute message object keys
            let keys: Vec<&String> = messages[0]["message"].as_object().unwrap().keys().collect();
            assert_eq!(keys, vec!["conversation", "senderKeyDistributionMessage"]);
        }
        other => panic!("expected MessagesUpsert, got {other:?}"),
    }

    // 4. Alice now sends a group skmsg using the distributed sender key -> Bob decrypts it!
    let grp_msg = Message {
        device_sent_message: Some(DeviceSentMessage {
            destination_jid: Some("120363999@g.us".into()),
            message: Some(Box::new(Message::text("mensaje de grupo e2e"))),
            phash: None,
        }),
        ..Default::default()
    };
    let skmsg_wire = alice_group
        .encrypt_wire(&grp_name, &write_random_pad_max_16(&grp_msg.encode()))
        .unwrap();
    let incoming_skmsg = BinaryNode::new("message")
        .with_attr("id", "MSG-GRP-1")
        .with_attr("from", "120363999@g.us")
        .with_attr("participant", "50411111111@s.whatsapp.net")
        .with_attr("t", "1700000200")
        .with_children(vec![BinaryNode::new("enc")
            .with_attr("v", "2")
            .with_attr("type", "skmsg")
            .with_bytes(skmsg_wire)]);

    let grp_replies = bob_sock.handle_incoming_node_replies(incoming_skmsg).await;
    assert_eq!(grp_replies.len(), 2);
    assert_eq!(grp_replies[0].tag, "ack");
    assert_eq!(grp_replies[1].tag, "receipt");
    match bob_rx.recv().await.unwrap() {
        BaileysEvent::MessagesUpsert { messages, .. } => {
            assert_eq!(messages[0]["key"]["remoteJid"], json!("120363999@g.us"));
            assert_eq!(
                messages[0]["key"]["participant"],
                json!("50411111111@s.whatsapp.net")
            );
            assert_eq!(
                messages[0]["message"]["conversation"],
                json!("mensaje de grupo e2e")
            );
        }
        other => panic!("expected group MessagesUpsert, got {other:?}"),
    }

    // 5. Undecryptable message triggers ACK + retry receipt!
    let bad_msg = BinaryNode::new("message")
        .with_attr("id", "MSG-BAD-1")
        .with_attr("from", "50499999999@s.whatsapp.net")
        .with_attr("t", "1700000300")
        .with_children(vec![BinaryNode::new("enc")
            .with_attr("v", "2")
            .with_attr("type", "msg")
            .with_bytes(vec![0x33, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])]);
    let bad_replies = bob_sock.handle_incoming_node_replies(bad_msg).await;
    assert_eq!(bad_replies.len(), 2);
    assert_eq!(bad_replies[0].tag, "ack");
    assert_eq!(bad_replies[1].tag, "receipt");
    assert_eq!(bad_replies[1].attr("type"), Some("retry"));

    // 6. Media upload URL builder
    let url = build_media_upload_url("mmg.whatsapp.net", "image", &[1u8; 32], "authTok").unwrap();
    assert!(url.starts_with("https://mmg.whatsapp.net/mms/image/"));
    assert!(url.contains("auth=authTok"));
}

#[tokio::test]
async fn test_signal_session_archiving_and_auth_state_persistence() {
    use bugleys::proto::Message;
    use bugleys::signal::{decode_pre_key_whisper_message, DoubleRatchetSession, PreKeyBundle};
    use bugleys::types::{BaileysEvent, Contact};
    use bugleys::utils::crypto::generate_signal_pub_key;
    use bugleys::utils::use_sqlite_auth_state::SqliteAuthState;

    let alice_creds = init_auth_creds();
    let mut bob_creds = init_auth_creds();
    bob_creds.me = Some(Contact {
        id: "50422222222@s.whatsapp.net".into(),
        lid: None,
        phone_number: None,
        name: Some("Bob".into()),
        notify: None,
        verified_name: None,
        img_url: None,
        status: None,
    });

    let bob_spk_sig = Curve::sign(
        &bob_creds.signed_identity_key.private,
        &generate_signal_pub_key(&bob_creds.signed_pre_key.key_pair.public),
    )
    .unwrap();
    let bundle = PreKeyBundle {
        registration_id: bob_creds.registration_id,
        identity_key: bob_creds.signed_identity_key.public.clone(),
        signed_pre_key_id: bob_creds.signed_pre_key.key_id,
        signed_pre_key: bob_creds.signed_pre_key.key_pair.public.clone(),
        signed_pre_key_signature: bob_spk_sig,
        pre_key_id: None,
        pre_key: None,
    };

    // Session 1 established between Alice and Bob
    let mut alice_s1 =
        DoubleRatchetSession::init_outgoing(&alice_creds.signed_identity_key, &bundle).unwrap();
    let (_, pk1) = alice_s1
        .encrypt_wire(
            &write_random_pad_max_16(&Message::text("m1").encode()),
            &alice_creds.signed_identity_key.public,
            alice_creds.registration_id,
        )
        .unwrap();
    let delayed_pk1 = alice_s1
        .encrypt_wire(
            &write_random_pad_max_16(&Message::text("delayed from session 1").encode()),
            &alice_creds.signed_identity_key.public,
            alice_creds.registration_id,
        )
        .unwrap()
        .1;
    let delayed_whisper = decode_pre_key_whisper_message(&delayed_pk1).unwrap().message;

    let bob_sock = make_wa_socket(ConnectionConfig::default(), Some(bob_creds.clone()));
    bob_sock
        .handle_incoming_node_replies(
            BinaryNode::new("message")
                .with_attr("id", "S1-1")
                .with_attr("from", "50411111111@s.whatsapp.net")
                .with_attr("t", "1700000001")
                .with_children(vec![BinaryNode::new("enc")
                    .with_attr("v", "2")
                    .with_attr("type", "pkmsg")
                    .with_bytes(pk1)]),
        )
        .await;

    // Session 2 replaces active session on Bob (Session 1 is archived in `previous`)
    let mut alice_s2 =
        DoubleRatchetSession::init_outgoing(&alice_creds.signed_identity_key, &bundle).unwrap();
    let (_, pk2) = alice_s2
        .encrypt_wire(
            &write_random_pad_max_16(&Message::text("session 2 active").encode()),
            &alice_creds.signed_identity_key.public,
            alice_creds.registration_id,
        )
        .unwrap();
    bob_sock
        .handle_incoming_node_replies(
            BinaryNode::new("message")
                .with_attr("id", "S2-1")
                .with_attr("from", "50411111111@s.whatsapp.net")
                .with_attr("t", "1700000002")
                .with_children(vec![BinaryNode::new("enc")
                    .with_attr("v", "2")
                    .with_attr("type", "pkmsg")
                    .with_bytes(pk2)]),
        )
        .await;

    // Persist Signal state to BOTH MultiFileAuthState and SqliteAuthState
    let snap = bob_sock.export_signal_state().await;
    let dir = tempfile::tempdir().unwrap();
    let mf = MultiFileAuthState::open(dir.path()).await.unwrap();
    mf.save_signal_state(&snap).await.unwrap();
    let loaded_mf = mf.load_signal_state().await.unwrap().unwrap();

    let sq = SqliteAuthState::open_in_memory().unwrap();
    sq.save_signal_state(&snap).unwrap();
    let loaded_sq = sq.load_signal_state().unwrap().unwrap();
    assert_eq!(
        loaded_sq
            .sessions
            .get_record("50411111111.0")
            .unwrap()
            .previous
            .len(),
        1
    );

    // Simulate restart into a fresh WASocket and decrypt the delayed WhisperMessage from Session 1!
    let bob_restarted = make_wa_socket(ConnectionConfig::default(), Some(bob_creds));
    bob_restarted.import_signal_state(loaded_mf).await;
    let mut rx = bob_restarted.subscribe();

    bob_restarted
        .handle_incoming_node_replies(
            BinaryNode::new("message")
                .with_attr("id", "S1-DELAYED")
                .with_attr("from", "50411111111@s.whatsapp.net")
                .with_attr("t", "1700000003")
                .with_children(vec![BinaryNode::new("enc")
                    .with_attr("v", "2")
                    .with_attr("type", "msg")
                    .with_bytes(delayed_whisper)]),
        )
        .await;

    match rx.recv().await.unwrap() {
        BaileysEvent::MessagesUpsert { messages, .. } => {
            assert_eq!(
                messages[0]["message"]["conversation"],
                json!("delayed from session 1")
            );
        }
        other => panic!("expected MessagesUpsert after restart, got {other:?}"),
    }
}
