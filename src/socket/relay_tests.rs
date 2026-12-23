use super::*;
use crate::defaults::ConnectionConfig;
use crate::proto::Message;
use crate::types::{AccountDetails, Contact};
use crate::utils::auth_utils::init_auth_creds;
use crate::utils::crypto::Curve;
use crate::utils::generics::encode_big_endian;
use crate::wa_binary::{decode_binary_node, get_binary_node_children};

#[derive(Default, Clone)]
struct FakeConfig {
    group_addressing: String,
    participants: Vec<(String, Option<String>, Option<String>)>,
    devices: HashMap<String, Vec<u16>>,
    bundles: HashMap<String, (AuthenticationCreds, u32, crate::types::KeyPair)>,
}

struct FakeServer {
    captured: Arc<Mutex<Vec<BinaryNode>>>,
    config: Arc<Mutex<FakeConfig>>,
}

fn contact(id: &str, lid: Option<&str>) -> Contact {
    Contact {
        id: id.to_string(),
        lid: lid.map(ToString::to_string),
        phone_number: None,
        name: None,
        notify: None,
        verified_name: None,
        img_url: None,
        status: None,
    }
}

fn test_creds(id: &str, lid: Option<&str>) -> AuthenticationCreds {
    let mut creds = init_auth_creds();
    creds.me = Some(contact(id, lid));
    creds.account = Some(AccountDetails {
        details: Some(vec![1, 2, 3]),
        account_signature_key: Some(vec![4; 32]),
        account_signature: Some(vec![5; 64]),
        device_signature: Some(vec![6; 64]),
    });
    creds.registered = true;
    creds
}

fn bundle_user_node(
    jid: &str,
    creds: &AuthenticationCreds,
    opk_id: u32,
    opk: &crate::types::KeyPair,
) -> BinaryNode {
    BinaryNode::new("user")
        .with_attr("jid", jid)
        .with_children(vec![
            BinaryNode::new("registration")
                .with_bytes(encode_big_endian(u64::from(creds.registration_id), 4)),
            BinaryNode::new("type").with_bytes(crate::defaults::KEY_BUNDLE_TYPE.to_vec()),
            BinaryNode::new("identity").with_bytes(creds.signed_identity_key.public.clone()),
            BinaryNode::new("skey").with_children(vec![
                BinaryNode::new("id")
                    .with_bytes(encode_big_endian(u64::from(creds.signed_pre_key.key_id), 3)),
                BinaryNode::new("value").with_bytes(creds.signed_pre_key.key_pair.public.clone()),
                BinaryNode::new("signature").with_bytes(creds.signed_pre_key.signature.clone()),
            ]),
            BinaryNode::new("key").with_children(vec![
                BinaryNode::new("id").with_bytes(encode_big_endian(u64::from(opk_id), 3)),
                BinaryNode::new("value").with_bytes(opk.public.clone()),
            ]),
        ])
}

async fn install_fake_server(sock: &WASocket, config: FakeConfig) -> FakeServer {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let config = Arc::new(Mutex::new(config));
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
    let pending = sock.pending_queries.clone();
    let captured_task = captured.clone();
    let config_task = config.clone();
    let task = tokio::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            let Ok(node) = decode_binary_node(&bytes) else {
                continue;
            };
            captured_task.lock().await.push(node.clone());
            if node.tag != "iq" {
                continue;
            }
            let Some(tag) = node.attr("id").map(ToString::to_string) else {
                continue;
            };
            let cfg = config_task.lock().await.clone();
            let reply = match node.attr("xmlns") {
                Some("w:g2") => {
                    let to = node.attr("to").unwrap_or_default().to_string();
                    let group_id = to.trim_end_matches("@g.us").to_string();
                    let participants = cfg
                        .participants
                        .iter()
                        .map(|(jid, lid, phone)| {
                            let mut participant =
                                BinaryNode::new("participant").with_attr("jid", jid.clone());
                            if let Some(lid) = lid {
                                participant = participant.with_attr("lid", lid.clone());
                            }
                            if let Some(phone) = phone {
                                participant = participant.with_attr("phone_number", phone.clone());
                            }
                            participant
                        })
                        .collect();
                    let mut group = BinaryNode::new("group")
                        .with_attr("id", group_id)
                        .with_attr("subject", "test");
                    if !cfg.group_addressing.is_empty() {
                        group = group.with_attr("addressing_mode", cfg.group_addressing.clone());
                    }
                    BinaryNode::new("iq")
                        .with_attr("id", tag.clone())
                        .with_attr("type", "result")
                        .with_children(vec![group.with_children(participants)])
                }
                Some("usync") => {
                    let mut users = Vec::new();
                    if let Some(usync) = get_binary_node_child(&node, "usync") {
                        if let Some(list) = get_binary_node_child(usync, "list") {
                            for user in get_binary_node_children(list, "user") {
                                let Some(jid) = user.attr("jid") else {
                                    continue;
                                };
                                let device_nodes = cfg
                                    .devices
                                    .get(jid)
                                    .cloned()
                                    .unwrap_or_else(|| vec![0])
                                    .into_iter()
                                    .map(|device| {
                                        BinaryNode::new("device")
                                            .with_attr("id", device.to_string())
                                            .with_attr("key-index", "1")
                                    })
                                    .collect();
                                users.push(
                                    BinaryNode::new("user").with_attr("jid", jid).with_children(
                                        vec![BinaryNode::new("devices")
                                            .with_children(vec![BinaryNode::new("device-list")
                                                .with_children(device_nodes)])],
                                    ),
                                );
                            }
                        }
                    }
                    BinaryNode::new("iq")
                        .with_attr("id", tag.clone())
                        .with_attr("type", "result")
                        .with_children(vec![BinaryNode::new("usync")
                            .with_children(vec![BinaryNode::new("list").with_children(users)])])
                }
                Some("encrypt") => {
                    let mut users = Vec::new();
                    if let Some(key) = get_binary_node_child(&node, "key") {
                        for user in get_binary_node_children(key, "user") {
                            let Some(jid) = user.attr("jid") else {
                                continue;
                            };
                            if let Some((creds, opk_id, opk)) = cfg.bundles.get(jid) {
                                users.push(bundle_user_node(jid, creds, *opk_id, opk));
                            }
                        }
                    }
                    BinaryNode::new("iq")
                        .with_attr("id", tag.clone())
                        .with_attr("type", "result")
                        .with_children(vec![BinaryNode::new("list").with_children(users)])
                }
                _ => BinaryNode::new("iq")
                    .with_attr("id", tag.clone())
                    .with_attr("type", "result"),
            };
            if let Some(waiter) = pending.lock().await.remove(&tag) {
                let _ = waiter.send(reply);
            }
        }
    });
    *sock.connection.lock().await = Some(Connection { tx, task });
    FakeServer { captured, config }
}

async fn captured_messages(server: &FakeServer) -> Vec<BinaryNode> {
    server
        .captured
        .lock()
        .await
        .iter()
        .filter(|node| node.tag == "message")
        .cloned()
        .collect()
}

async fn wait_for_messages(server: &FakeServer, count: usize) -> Vec<BinaryNode> {
    for _ in 0..200 {
        let messages = captured_messages(server).await;
        if messages.len() >= count {
            return messages;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    captured_messages(server).await
}

fn participant_targets(stanza: &BinaryNode) -> Vec<String> {
    let Some(participants) = get_binary_node_child(stanza, "participants") else {
        return Vec::new();
    };
    get_binary_node_children(participants, "to")
        .into_iter()
        .filter_map(|to| to.attr("jid").map(ToString::to_string))
        .collect()
}

fn enc_nodes_for(stanza: &BinaryNode, target: &str) -> Vec<BinaryNode> {
    let mut out = Vec::new();
    if let Some(participants) = get_binary_node_child(stanza, "participants") {
        for to in get_binary_node_children(participants, "to") {
            if to.attr("jid") == Some(target) {
                out.extend(get_binary_node_children(to, "enc").into_iter().cloned());
            }
        }
    }
    out
}

struct GroupFixture {
    sock: WASocket,
    server: FakeServer,
    peer_sock: WASocket,
}

async fn group_fixture() -> GroupFixture {
    let me_creds = test_creds("50411111111:5@s.whatsapp.net", Some("111000111:5@lid"));
    let sock = WASocket::new(ConnectionConfig::default(), Some(me_creds));
    let peer_creds = test_creds("50422222222@s.whatsapp.net", Some("222000222@lid"));
    let peer_sock = WASocket::new(ConnectionConfig::default(), Some(peer_creds.clone()));
    let peer_opk = Curve::generate_key_pair();
    peer_sock
        .pre_key_manager
        .lock()
        .await
        .pre_keys
        .insert(11, peer_opk.clone());
    let peer2_creds = test_creds("50433333333@s.whatsapp.net", Some("333000333@lid"));
    let own_primary_creds = test_creds("50411111111@s.whatsapp.net", Some("111000111@lid"));
    let mut bundles = HashMap::new();
    bundles.insert("222000222:3@lid".to_string(), (peer_creds, 11, peer_opk));
    bundles.insert(
        "333000333@lid".to_string(),
        (peer2_creds, 12, Curve::generate_key_pair()),
    );
    bundles.insert(
        "111000111@lid".to_string(),
        (own_primary_creds, 13, Curve::generate_key_pair()),
    );
    let mut devices = HashMap::new();
    devices.insert("111000111@lid".to_string(), vec![0, 5]);
    devices.insert("222000222@lid".to_string(), vec![3]);
    devices.insert("333000333@lid".to_string(), vec![0]);
    let config = FakeConfig {
        group_addressing: "lid".to_string(),
        participants: vec![
            (
                "111000111@lid".to_string(),
                None,
                Some("50411111111@s.whatsapp.net".to_string()),
            ),
            (
                "222000222@lid".to_string(),
                None,
                Some("50422222222@s.whatsapp.net".to_string()),
            ),
            (
                "333000333@lid".to_string(),
                None,
                Some("50433333333@s.whatsapp.net".to_string()),
            ),
        ],
        devices,
        bundles,
    };
    let server = install_fake_server(&sock, config).await;
    GroupFixture {
        sock,
        server,
        peer_sock,
    }
}

#[tokio::test]
async fn group_lid_send_uses_lid_sender_key_and_device_identity() {
    let fixture = group_fixture().await;
    let group = "120363999@g.us";
    let msg_id = fixture
        .sock
        .send_text(group, "hola grupo lid")
        .await
        .unwrap();
    let messages = wait_for_messages(&fixture.server, 1).await;
    assert_eq!(messages.len(), 1);
    let stanza = &messages[0];
    assert_eq!(stanza.attr("id"), Some(msg_id.as_str()));
    assert_eq!(stanza.attr("addressing_mode"), Some("lid"));
    let targets = participant_targets(stanza);
    assert!(
        targets.contains(&"222000222:3@lid".to_string()),
        "{targets:?}"
    );
    assert!(
        targets.contains(&"333000333@lid".to_string()),
        "{targets:?}"
    );
    assert!(
        targets.contains(&"111000111@lid".to_string()),
        "{targets:?}"
    );
    assert!(
        !targets.contains(&"111000111:5@lid".to_string()),
        "{targets:?}"
    );
    assert!(get_binary_node_child(stanza, "device-identity").is_some());
    let sk_enc = get_binary_node_children(stanza, "enc")
        .into_iter()
        .find(|enc| enc.attr("type") == Some("skmsg"))
        .expect("skmsg enc")
        .clone();
    let mut incoming_children = enc_nodes_for(stanza, "222000222:3@lid");
    assert_eq!(incoming_children.len(), 1);
    assert_eq!(incoming_children[0].attr("type"), Some("pkmsg"));
    incoming_children.push(sk_enc);
    let incoming = BinaryNode::new("message")
        .with_attr("id", msg_id.clone())
        .with_attr("from", group)
        .with_attr("participant", "111000111:5@lid")
        .with_attr("t", "1700000000")
        .with_children(incoming_children);
    let mut peer_rx = fixture.peer_sock.subscribe();
    let replies = fixture
        .peer_sock
        .handle_incoming_node_replies(incoming)
        .await;
    assert_eq!(replies.len(), 2);
    match peer_rx.recv().await.unwrap() {
        BaileysEvent::MessagesUpsert { messages, .. } => {
            assert_eq!(messages[0]["message"]["conversation"], "hola grupo lid");
        }
        other => panic!("expected MessagesUpsert, got {other:?}"),
    }
    fixture.sock.send_text(group, "segundo").await.unwrap();
    let messages = wait_for_messages(&fixture.server, 2).await;
    assert_eq!(messages.len(), 2);
    assert!(participant_targets(&messages[1]).is_empty());
    assert!(get_binary_node_child(&messages[1], "device-identity").is_none());
    {
        let mut cfg = fixture.server.config.lock().await;
        cfg.participants.push((
            "444000444@lid".to_string(),
            None,
            Some("50444444444@s.whatsapp.net".to_string()),
        ));
        cfg.devices.insert("444000444@lid".to_string(), vec![0]);
        cfg.bundles.insert(
            "444000444@lid".to_string(),
            (
                test_creds("50444444444@s.whatsapp.net", Some("444000444@lid")),
                14,
                Curve::generate_key_pair(),
            ),
        );
    }
    fixture.sock.send_text(group, "tercero").await.unwrap();
    let messages = wait_for_messages(&fixture.server, 3).await;
    assert_eq!(messages.len(), 3);
    assert_eq!(
        participant_targets(&messages[2]),
        vec!["444000444@lid".to_string()]
    );
    assert!(get_binary_node_child(&messages[2], "device-identity").is_some());
}

#[tokio::test]
async fn group_retry_receipt_resends_and_forgets_sender_key_memory() {
    let fixture = group_fixture().await;
    let group = "120363999@g.us";
    let msg_id = fixture
        .sock
        .send_text(group, "reintenta esto")
        .await
        .unwrap();
    let receipt = BinaryNode::new("receipt")
        .with_attr("id", msg_id.clone())
        .with_attr("from", group)
        .with_attr("participant", "222000222:3@lid")
        .with_attr("type", "retry")
        .with_attr("t", "1700000100")
        .with_children(vec![
            BinaryNode::new("retry")
                .with_attr("count", "1")
                .with_attr("id", msg_id.clone())
                .with_attr("t", "1700000100")
                .with_attr("v", "1"),
            BinaryNode::new("registration").with_bytes(vec![0, 0, 0, 7]),
        ]);
    let replies = fixture.sock.handle_incoming_node_replies(receipt).await;
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert_eq!(replies[0].tag, "ack");
    let resend = &replies[1];
    assert_eq!(resend.tag, "message");
    assert_eq!(resend.attr("id"), Some(msg_id.as_str()));
    assert_eq!(resend.attr("to"), Some(group));
    assert_eq!(resend.attr("participant"), Some("222000222:3@lid"));
    assert_eq!(resend.attr("addressing_mode"), None);
    assert!(get_binary_node_child(resend, "device-identity").is_some());
    let enc = get_binary_node_children(resend, "enc")
        .into_iter()
        .next()
        .expect("retry enc")
        .clone();
    assert_eq!(enc.attr("count"), Some("1"));
    assert!(matches!(enc.attr("type"), Some("msg" | "pkmsg")));
    let incoming = BinaryNode::new("message")
        .with_attr("id", msg_id.clone())
        .with_attr("from", group)
        .with_attr("participant", "111000111:5@lid")
        .with_attr("t", "1700000100")
        .with_children(vec![enc]);
    let mut peer_rx = fixture.peer_sock.subscribe();
    fixture
        .peer_sock
        .handle_incoming_node_replies(incoming)
        .await;
    match peer_rx.recv().await.unwrap() {
        BaileysEvent::MessagesUpsert { messages, .. } => {
            assert_eq!(messages[0]["message"]["conversation"], "reintenta esto");
            assert!(
                messages[0]["message"]
                    .get("senderKeyDistributionMessage")
                    .is_some(),
                "{}",
                messages[0]["message"]
            );
        }
        other => panic!("expected MessagesUpsert, got {other:?}"),
    }
    fixture
        .sock
        .send_text(group, "despues del retry")
        .await
        .unwrap();
    let messages = wait_for_messages(&fixture.server, 2).await;
    let last = messages.last().unwrap();
    assert_eq!(
        participant_targets(last),
        vec!["222000222:3@lid".to_string()]
    );
}

#[tokio::test]
async fn dm_retry_budget_and_get_message_callback() {
    let me_creds = test_creds("50411111111:5@s.whatsapp.net", Some("111000111:5@lid"));
    let sock = WASocket::new(ConnectionConfig::default(), Some(me_creds));
    let peer_creds = test_creds("50422222222@s.whatsapp.net", Some("222000222@lid"));
    let mut bundles = HashMap::new();
    bundles.insert(
        "222000222@lid".to_string(),
        (peer_creds, 21, Curve::generate_key_pair()),
    );
    let mut devices = HashMap::new();
    devices.insert("222000222@lid".to_string(), vec![0]);
    devices.insert("111000111@lid".to_string(), vec![5]);
    let server = install_fake_server(
        &sock,
        FakeConfig {
            devices,
            bundles,
            ..Default::default()
        },
    )
    .await;
    sock.set_get_message_callback(Some(Arc::new(|key| {
        Box::pin(async move {
            assert_eq!(key.id.as_deref(), Some("MSG-RETRY-1"));
            Some(Message::text("desde getMessage"))
        })
    })));
    let mut resends = 0;
    for count in 1..=6 {
        let receipt = BinaryNode::new("receipt")
            .with_attr("id", "MSG-RETRY-1")
            .with_attr("from", "222000222@lid")
            .with_attr("type", "retry")
            .with_children(vec![BinaryNode::new("retry")
                .with_attr("count", count.to_string())
                .with_attr("id", "MSG-RETRY-1")
                .with_attr("t", "1700000200")
                .with_attr("v", "1")]);
        let replies = sock.handle_incoming_node_replies(receipt).await;
        resends += replies.iter().filter(|node| node.tag == "message").count();
        if count == 1 {
            let resend = replies.iter().find(|node| node.tag == "message").unwrap();
            assert_eq!(resend.attr("to"), Some("222000222@lid"));
            assert_eq!(resend.attr("device_fanout"), Some("false"));
            assert!(get_binary_node_child(resend, "device-identity").is_some());
        }
    }
    assert_eq!(resends, 5);
    assert!(captured_messages(&server).await.is_empty());
}

#[tokio::test]
async fn retry_receipt_key_bundle_injects_session() {
    let me_creds = test_creds("50411111111:5@s.whatsapp.net", Some("111000111:5@lid"));
    let sock = WASocket::new(ConnectionConfig::default(), Some(me_creds));
    let peer_creds = test_creds("50422222222@s.whatsapp.net", Some("222000222@lid"));
    let peer_sock = WASocket::new(ConnectionConfig::default(), Some(peer_creds.clone()));
    let peer_opk = Curve::generate_key_pair();
    peer_sock
        .pre_key_manager
        .lock()
        .await
        .pre_keys
        .insert(31, peer_opk.clone());
    sock.retry_manager.add_recent_message(
        "222000222@lid",
        "MSG-BUNDLE-1",
        serde_json::to_value(Message::text("con bundle")).unwrap(),
    );
    let bundle_node = bundle_user_node("222000222@lid", &peer_creds, 31, &peer_opk);
    let keys_children = match bundle_node.content.clone() {
        Some(BinaryNodeContent::Nodes(nodes)) => nodes
            .into_iter()
            .filter(|node| node.tag != "registration")
            .collect(),
        _ => Vec::new(),
    };
    let receipt = BinaryNode::new("receipt")
        .with_attr("id", "MSG-BUNDLE-1")
        .with_attr("from", "222000222@lid")
        .with_attr("type", "retry")
        .with_children(vec![
            BinaryNode::new("retry")
                .with_attr("count", "2")
                .with_attr("id", "MSG-BUNDLE-1")
                .with_attr("t", "1700000300")
                .with_attr("v", "1"),
            BinaryNode::new("registration")
                .with_bytes(encode_big_endian(u64::from(peer_creds.registration_id), 4)),
            BinaryNode::new("keys").with_children(keys_children),
        ]);
    let replies = sock.handle_incoming_node_replies(receipt).await;
    let resend = replies
        .iter()
        .find(|node| node.tag == "message")
        .expect("resend stanza")
        .clone();
    let enc = get_binary_node_children(&resend, "enc")
        .into_iter()
        .next()
        .expect("retry enc")
        .clone();
    assert_eq!(enc.attr("type"), Some("pkmsg"));
    assert_eq!(enc.attr("count"), Some("2"));
    let incoming = BinaryNode::new("message")
        .with_attr("id", "MSG-BUNDLE-1")
        .with_attr("from", "111000111:5@lid")
        .with_attr("t", "1700000300")
        .with_children(vec![enc]);
    let mut peer_rx = peer_sock.subscribe();
    peer_sock.handle_incoming_node_replies(incoming).await;
    match peer_rx.recv().await.unwrap() {
        BaileysEvent::MessagesUpsert { messages, .. } => {
            assert_eq!(messages[0]["message"]["conversation"], "con bundle");
        }
        other => panic!("expected MessagesUpsert, got {other:?}"),
    }
}

#[tokio::test]
async fn second_incoming_decrypt_failure_retry_receipt_carries_keys() {
    let me_creds = test_creds("50411111111:5@s.whatsapp.net", Some("111000111:5@lid"));
    let sock = WASocket::new(ConnectionConfig::default(), Some(me_creds));
    let bad = || {
        BinaryNode::new("message")
            .with_attr("id", "MSG-BAD-RETRY")
            .with_attr("from", "50499999999@s.whatsapp.net")
            .with_attr("t", "1700000400")
            .with_children(vec![BinaryNode::new("enc")
                .with_attr("v", "2")
                .with_attr("type", "msg")
                .with_bytes(vec![0x33, 0, 1, 2, 3, 4, 5, 6, 7, 8])])
    };
    let first = sock.handle_incoming_node_replies(bad()).await;
    let first_receipt = first.iter().find(|node| node.tag == "receipt").unwrap();
    assert!(get_binary_node_child(first_receipt, "keys").is_none());
    let second = sock.handle_incoming_node_replies(bad()).await;
    let second_receipt = second.iter().find(|node| node.tag == "receipt").unwrap();
    let keys = get_binary_node_child(second_receipt, "keys").expect("keys node");
    assert!(get_binary_node_child(keys, "device-identity").is_some());
    assert!(get_binary_node_child(keys, "identity").is_some());
    assert!(get_binary_node_child(keys, "skey").is_some());
    assert!(get_binary_node_child(keys, "key").is_some());
}

#[tokio::test]
async fn sound_sticker_and_poll_routing() {
    let fixture = group_fixture().await;
    let group = "120363999@g.us";
    let sticker = serde_json::json!({"audioStickerMessage":{"message":{"stickerMessage":{"url":"x","audioMessage":{"url":"y","seconds":2}}}}});
    fixture.sock.send_proto_json(group, &sticker).await.unwrap();
    fixture.sock.send_proto_json(group,&serde_json::json!({"pollCreationMessage":{"name":"Test","options":[{"optionName":"Yes"},{"optionName":"No"}]}})).await.unwrap();
    let messages = wait_for_messages(&fixture.server, 2).await;
    assert_eq!(messages[0].attr("type"), Some("media"));
    assert_eq!(
        get_binary_node_child(&messages[0], "enc")
            .unwrap()
            .attr("mediatype"),
        Some("sticker")
    );
    assert_eq!(messages[1].attr("type"), Some("poll"));
}

#[tokio::test]
async fn sound_sticker_survives_retry_and_peer_decryption() {
    let fixture = group_fixture().await;
    let group = "120363999@g.us";
    let msg_id = fixture
        .sock
        .send_proto_json(group,&serde_json::json!({"audioStickerMessage":{"message":{"stickerMessage":{"audioMessage":{"url":"example","seconds":2}}}}}))
        .await
        .unwrap();
    let receipt = BinaryNode::new("receipt")
        .with_attr("id", msg_id.clone())
        .with_attr("from", group)
        .with_attr("participant", "222000222:3@lid")
        .with_attr("type", "retry")
        .with_attr("t", "1700000100")
        .with_children(vec![
            BinaryNode::new("retry")
                .with_attr("count", "1")
                .with_attr("id", msg_id.clone())
                .with_attr("t", "1700000100")
                .with_attr("v", "1"),
            BinaryNode::new("registration").with_bytes(vec![0, 0, 0, 7]),
        ]);
    let replies = fixture.sock.handle_incoming_node_replies(receipt).await;
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert_eq!(replies[0].tag, "ack");
    let resend = &replies[1];
    assert_eq!(resend.tag, "message");
    assert_eq!(resend.attr("id"), Some(msg_id.as_str()));
    assert_eq!(resend.attr("to"), Some(group));
    assert_eq!(resend.attr("participant"), Some("222000222:3@lid"));
    assert_eq!(resend.attr("addressing_mode"), None);
    assert!(get_binary_node_child(resend, "device-identity").is_some());
    let enc = get_binary_node_children(resend, "enc")
        .into_iter()
        .next()
        .expect("retry enc")
        .clone();
    assert_eq!(enc.attr("count"), Some("1"));
    assert!(matches!(enc.attr("type"), Some("msg" | "pkmsg")));
    let incoming = BinaryNode::new("message")
        .with_attr("id", msg_id.clone())
        .with_attr("from", group)
        .with_attr("participant", "111000111:5@lid")
        .with_attr("t", "1700000100")
        .with_children(vec![enc]);
    let mut peer_rx = fixture.peer_sock.subscribe();
    fixture
        .peer_sock
        .handle_incoming_node_replies(incoming)
        .await;
    match peer_rx.recv().await.unwrap() {
        BaileysEvent::MessagesUpsert { messages, .. } => {
            assert_eq!(
                messages[0]["message"]["audioStickerMessage"]["message"]["stickerMessage"]
                    ["audioMessage"]["seconds"],
                2
            );
            assert!(
                messages[0]["message"]
                    .get("senderKeyDistributionMessage")
                    .is_some(),
                "{}",
                messages[0]["message"]
            );
        }
        other => panic!("expected MessagesUpsert, got {other:?}"),
    }
}
