use bugleys::socket::{
    build_group_create_iq, build_receipt_node, extract_group_admin_reports, extract_group_metadata,
    parse_presence,
};
use bugleys::wa_binary::{get_binary_node_child, BinaryNode};
use bugleys::{BaileysEvent, ConnectionConfig, WASocket};

#[test]
fn metadata_defaults_and_creation_key() {
    let group = BinaryNode::new("group")
        .with_attr("id", "123")
        .with_attr("creator", "1:2@s.whatsapp.net")
        .with_children(vec![
            BinaryNode::new("participant").with_attr("jid", "1@lid")
        ]);
    let metadata =
        extract_group_metadata(&BinaryNode::new("iq").with_children(vec![group])).unwrap();
    assert_eq!(metadata.id, "123@g.us");
    assert_eq!(metadata.owner.as_deref(), Some("1@s.whatsapp.net"));
    assert_eq!(metadata.size, Some(1));
    assert_eq!(metadata.addressing_mode.as_deref(), Some("pn"));
    let missing = BinaryNode::new("iq").with_children(vec![BinaryNode::new("group")]);
    assert!(extract_group_metadata(&missing).is_none());
    let creation = build_group_create_iq("id", "group", &[]);
    let create = get_binary_node_child(&creation, "create").unwrap();
    assert!(create.attr("key").is_some_and(|s| !s.is_empty()));
}

#[test]
fn reports_ignore_incomplete_entries() {
    let report = BinaryNode::new("report")
        .with_attr("message_id", "M1")
        .with_children(vec![
            BinaryNode::new("reporter")
                .with_attr("jid", "1@lid")
                .with_attr("timestamp", "10"),
            BinaryNode::new("reporter"),
        ]);
    let reply = BinaryNode::new("iq").with_children(vec![
        BinaryNode::new("reports").with_children(vec![report, BinaryNode::new("report")])
    ]);
    let reports = extract_group_admin_reports(&reply);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].reporters.len(), 1);
    assert_eq!(reports[0].reporters[0].timestamp, 10);
}

#[test]
fn receipts_route_sender_and_status() {
    let ids = ["a".to_owned(), "b".to_owned()];
    let sender = build_receipt_node("12:3@s.whatsapp.net", &ids, Some("sender"), Some("9:2@lid"));
    assert_eq!(sender.attr("recipient"), Some("12@s.whatsapp.net"));
    assert_eq!(sender.attr("to"), Some("9:2@lid"));
    assert!(sender.attr("participant").is_none());
    assert!(sender.attr("t").is_none());
    let status = build_receipt_node("status@broadcast", &ids, Some("read-self"), Some("9@lid"));
    assert_eq!(status.attr("class"), Some("status"));
    assert!(status.attr("t").unwrap().parse::<u64>().is_ok());
    let list = get_binary_node_child(&status, "list").unwrap();
    assert_eq!(
        get_binary_node_child(list, "item").unwrap().attr("id"),
        Some("b")
    );
}

#[tokio::test]
async fn presence_and_chat_state() {
    let node = BinaryNode::new("presence")
        .with_attr("from", "1@lid")
        .with_attr("last", "deny")
        .with_attr("count", "5");
    let Some(BaileysEvent::PresenceUpdate { presences, .. }) = parse_presence(&node) else {
        panic!("missing presence")
    };
    assert!(presences["1@lid"].get("lastSeen").is_none());
    assert_eq!(presences["1@lid"]["groupOnlineCount"], 5);
    let socket = WASocket::new(ConnectionConfig::default(), None);
    let mut events = socket.subscribe();
    let recording = BinaryNode::new("chatstate")
        .with_attr("from", "2@g.us")
        .with_attr("participant", "1@lid")
        .with_children(vec![
            BinaryNode::new("composing").with_attr("media", "audio")
        ]);
    socket.handle_incoming_node(recording).await;
    let BaileysEvent::PresenceUpdate { id, presences } = events.try_recv().unwrap() else {
        panic!("missing chatstate")
    };
    assert_eq!(id, "2@g.us");
    assert_eq!(presences["1@lid"]["lastKnownPresence"], "recording");
    assert_eq!(
        socket
            .send_receipt("1@lid", None, &[], None)
            .await
            .unwrap_err()
            .status_code(),
        Some(400)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn auth_files_are_private() {
    use bugleys::utils::{
        use_multi_file_auth_state::MultiFileAuthState, use_sqlite_auth_state::SqliteAuthState,
    };
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let folder = temp.path().join("auth");
    let _store = MultiFileAuthState::open(&folder).await.unwrap();
    let db = temp.path().join("auth.sqlite");
    let _db = SqliteAuthState::open(&db).unwrap();
    for path in [folder.join("creds.json"), folder, db] {
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
}

#[test]
fn newsletter_metadata_and_cursors() {
    use bugleys::socket::{
        build_newsletter_messages, newsletter_invite_code, parse_newsletter_metadata,
    };
    let reply = serde_json::json!({"result":{"id":"1@newsletter","thread_metadata":{"name":{"text":"News"},"picture":null,"subscribers_count":"41"},"viewer_metadata":{"settings":[{"type":"MUTE_ADMIN_ACTIVITY","value":"ON"}]}}});
    let meta = parse_newsletter_metadata(&reply).unwrap();
    assert_eq!(meta["name"], "News");
    assert_eq!(meta["subscribers"], 41);
    assert_eq!(meta["mute_state"], "ON");
    assert!(meta.get("picture").is_none());
    assert_eq!(
        newsletter_invite_code(" https://www.whatsapp.com/channel/ABC?ref=2 "),
        "ABC"
    );
    assert!(build_newsletter_messages("1@newsletter", 20, None, Some(1), Some(2)).is_err());
    assert!(build_newsletter_messages("1@newsletter", 20, Some(1), None, None).is_err());
    let iq = build_newsletter_messages("1@newsletter", 20, Some(1), Some(2), None).unwrap();
    assert_eq!(iq.attr("to"), Some("1@newsletter"));
    let node = get_binary_node_child(&iq, "message_updates").unwrap();
    assert_eq!(node.attr("after"), Some("2"));
    assert_eq!(node.attr("since"), Some("1"));
}

#[test]
fn nested_nodes_are_bounded() {
    use bugleys::wa_binary::{decode_binary_node, encode_binary_node};
    let mut node = BinaryNode::new("leaf");
    for _ in 0..65 {
        node = BinaryNode::new("item").with_children(vec![node]);
    }
    let bytes = encode_binary_node(&node).unwrap();
    assert!(decode_binary_node(&bytes).is_err());
}
