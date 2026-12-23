use bugleys::signal::{GroupCipherStore, SenderKeyName};
use bugleys::socket::{
    build_device_identity_node, group_sender_identity, is_exact_sender_device_jid,
    is_own_device_jid, parse_retry_receipt, sender_key_name_for_identity,
    should_include_device_identity,
};
use bugleys::types::AccountDetails;
use bugleys::utils::message_retry_manager::MessageRetryManager;
use bugleys::wa_binary::{get_binary_node_child, BinaryNode, BinaryNodeContent};

#[test]
fn group_sender_identity_follows_addressing_mode() {
    let me_id = Some("50411111111:5@s.whatsapp.net");
    let me_lid = Some("111000111:5@lid");
    assert_eq!(
        group_sender_identity("lid", me_id, me_lid).as_deref(),
        me_lid
    );
    assert_eq!(group_sender_identity("pn", me_id, me_lid).as_deref(), me_id);
    assert_eq!(group_sender_identity("lid", me_id, None).as_deref(), me_id);
    let name = sender_key_name_for_identity("120363@g.us", "111000111@lid", 5);
    assert_eq!(name.sender_id, "111000111");
    assert_eq!(name.sender_device, 5);
    let name = sender_key_name_for_identity("120363@g.us", "111000111:9@lid", 5);
    assert_eq!(name.sender_device, 9);
}

#[test]
fn own_device_checks_separate_lid_and_pn_digits() {
    let me_id = Some("111000111:5@s.whatsapp.net");
    let me_lid = Some("222000222:5@lid");
    assert!(is_own_device_jid("222000222:9@lid", me_id, me_lid));
    assert!(!is_own_device_jid("111000111:9@lid", me_id, me_lid));
    assert!(is_own_device_jid(
        "111000111:9@s.whatsapp.net",
        me_id,
        me_lid
    ));
    assert!(!is_own_device_jid(
        "222000222:9@s.whatsapp.net",
        me_id,
        me_lid
    ));
    assert!(is_exact_sender_device_jid("222000222:5@lid", me_id, me_lid));
    assert!(!is_exact_sender_device_jid(
        "222000222:9@lid",
        me_id,
        me_lid
    ));
    assert!(is_exact_sender_device_jid(
        "111000111:5@s.whatsapp.net",
        me_id,
        me_lid
    ));
}

#[test]
fn device_identity_inclusion_matches_js_rules() {
    assert!(should_include_device_identity(true, &["msg"]));
    assert!(should_include_device_identity(true, &["skmsg"]));
    assert!(should_include_device_identity(false, &["msg", "pkmsg"]));
    assert!(!should_include_device_identity(false, &["msg", "skmsg"]));
    assert!(!should_include_device_identity(false, &[]));
    let account = AccountDetails {
        details: Some(vec![1, 2, 3]),
        account_signature_key: Some(vec![4; 32]),
        account_signature: Some(vec![5; 64]),
        device_signature: Some(vec![6; 64]),
    };
    let node = build_device_identity_node(Some(&account)).unwrap();
    assert_eq!(node.tag, "device-identity");
    assert!(node.attrs.is_empty());
    let Some(BinaryNodeContent::Bytes(bytes)) = &node.content else {
        panic!("device-identity bytes");
    };
    assert!(bytes.windows(32).any(|window| window == [4; 32]));
    assert!(build_device_identity_node(None).is_none());
}

#[test]
fn parse_retry_receipt_group_dm_and_rejections() {
    let me_id = Some("50411111111:5@s.whatsapp.net");
    let me_lid = Some("111000111:5@lid");
    let group_receipt = BinaryNode::new("receipt")
        .with_attr("id", "M1")
        .with_attr("from", "120363@g.us")
        .with_attr("participant", "222000222:3@lid")
        .with_attr("type", "retry")
        .with_children(vec![
            BinaryNode::new("retry")
                .with_attr("count", "2")
                .with_attr("id", "M1")
                .with_attr("error", "7"),
            BinaryNode::new("list")
                .with_children(vec![BinaryNode::new("item").with_attr("id", "M2")]),
        ]);
    let parsed = parse_retry_receipt(&group_receipt, me_id, me_lid).unwrap();
    assert_eq!(parsed.remote_jid, "120363@g.us");
    assert_eq!(parsed.participant, "222000222:3@lid");
    assert_eq!(parsed.ids, vec!["M1".to_string(), "M2".to_string()]);
    assert_eq!(parsed.count, 2);
    assert_eq!(parsed.error_code, Some(7));
    assert!(parsed.from_me);
    let own_dm = BinaryNode::new("receipt")
        .with_attr("id", "M3")
        .with_attr("from", "111000111@lid")
        .with_attr("recipient", "222000222@lid")
        .with_attr("type", "retry")
        .with_children(vec![BinaryNode::new("retry").with_attr("count", "1")]);
    let parsed = parse_retry_receipt(&own_dm, me_id, me_lid).unwrap();
    assert_eq!(parsed.remote_jid, "222000222@lid");
    assert_eq!(parsed.participant, "111000111@lid");
    assert!(parsed.from_me);
    let not_mine = BinaryNode::new("receipt")
        .with_attr("id", "M4")
        .with_attr("from", "222000222@lid")
        .with_attr("recipient", "111000111@lid")
        .with_attr("type", "retry")
        .with_children(vec![BinaryNode::new("retry").with_attr("count", "1")]);
    assert!(
        !parse_retry_receipt(&not_mine, me_id, me_lid)
            .unwrap()
            .from_me
    );
    let missing_retry = BinaryNode::new("receipt")
        .with_attr("id", "M5")
        .with_attr("from", "222000222@lid")
        .with_attr("type", "retry");
    assert!(parse_retry_receipt(&missing_retry, me_id, me_lid).is_none());
    let read_receipt = BinaryNode::new("receipt")
        .with_attr("id", "M6")
        .with_attr("from", "222000222@lid")
        .with_attr("type", "read");
    assert!(parse_retry_receipt(&read_receipt, me_id, me_lid).is_none());
}

#[test]
fn resend_budget_is_per_message_and_participant_with_wire_cap() {
    let manager = MessageRetryManager::new(5, 256);
    for _ in 0..5 {
        assert!(manager.try_accept_resend("M1", "222@lid", 1, true));
    }
    assert!(!manager.try_accept_resend("M1", "222@lid", 1, true));
    assert!(manager.try_accept_resend("M1", "333@lid", 1, true));
    assert!(!manager.try_accept_resend("M2", "222@lid", 6, true));
    assert!(manager.try_accept_resend("M2", "222@lid", 6, false));
    assert_eq!(manager.get_resend_count("M1", "222@lid"), 5);
}

#[test]
fn mark_retry_success_keeps_group_cache_and_drops_dm_cache() {
    let manager = MessageRetryManager::new(5, 256);
    manager.add_recent_message(
        "120363@g.us",
        "M1",
        serde_json::json!({"conversation": "x"}),
    );
    manager.add_recent_message("222@lid", "M2", serde_json::json!({"conversation": "y"}));
    manager.mark_retry_success("M1", "120363@g.us");
    manager.mark_retry_success("M2", "222@lid");
    assert!(manager.get_recent_message("120363@g.us", "M1").is_some());
    assert!(manager.get_recent_message("222@lid", "M2").is_none());
    let found = manager.find_recent_message_by_id("M1").unwrap();
    assert_eq!(found.0, "120363@g.us");
}

#[test]
fn distribution_for_current_state_advances_with_chain() {
    let mut store = GroupCipherStore::new();
    let name = SenderKeyName::new("120363@g.us", "111000111", 5);
    assert!(store.distribution_for(&name).is_none());
    let created = store.create_distribution(&name);
    let current = store.distribution_for(&name).unwrap();
    assert_eq!(current.id, created.id);
    assert_eq!(current.iteration, 0);
    store.encrypt_wire(&name, b"hello").unwrap();
    let advanced = store.distribution_for(&name).unwrap();
    assert_eq!(advanced.id, created.id);
    assert_eq!(advanced.iteration, 1);
    assert_ne!(advanced.chain_key, created.chain_key);
    let mut peer_store = GroupCipherStore::new();
    peer_store.process_distribution(&name, &created);
    assert!(peer_store.distribution_for(&name).is_none());
    assert!(store.remove_record(&name));
    assert!(!store.has_record(&name));
}

#[test]
fn retry_receipt_with_keys_builder_shape() {
    use bugleys::socket::build_retry_receipt_node_with_keys;
    use bugleys::types::{KeyPair, SignedKeyPair};
    let account = AccountDetails {
        details: Some(vec![1]),
        account_signature_key: Some(vec![2; 32]),
        account_signature: Some(vec![3; 64]),
        device_signature: Some(vec![4; 64]),
    };
    let pre_key = KeyPair {
        public: vec![9; 32],
        private: vec![8; 32],
    };
    let signed = SignedKeyPair {
        key_pair: KeyPair {
            public: vec![7; 32],
            private: vec![6; 32],
        },
        signature: vec![5; 64],
        key_id: 3,
    };
    let node = build_retry_receipt_node_with_keys(
        "M1",
        "120363@g.us",
        Some("222000222:3@lid"),
        None,
        2,
        1700000000,
        42,
        &[1; 32],
        (9, &pre_key),
        &signed,
        Some(&account),
    );
    assert_eq!(node.attr("type"), Some("retry"));
    assert_eq!(node.attr("participant"), Some("222000222:3@lid"));
    let keys = get_binary_node_child(&node, "keys").unwrap();
    for tag in ["type", "identity", "key", "skey", "device-identity"] {
        assert!(get_binary_node_child(keys, tag).is_some(), "{tag}");
    }
    assert!(get_binary_node_child(&node, "registration").is_some());
}
