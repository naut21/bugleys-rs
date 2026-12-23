use crate::defaults::{default_cache_ttls, ConnectionConfig, NOISE_WA_HEADER};
use crate::error::{BugleysError, Result};
use crate::signal::SignalRepository;
use crate::socket::chats::{
    build_fetch_blocklist_iq, build_fetch_privacy_settings_iq, build_presence_subscribe_node,
    build_presence_update_node, build_profile_status_iq, build_update_block_status_iq,
};
use crate::socket::device_cache::DeviceCache;
use crate::socket::extensions::{
    build_business_catalog_iq, build_community_link_group_iq, build_report_message_iq,
};
use crate::socket::groups::{
    build_group_create_iq, build_group_leave_iq, build_group_metadata_iq,
    build_group_participants_update_iq, build_group_setting_update_iq, build_group_subject_iq,
    extract_group_metadata, learn_group_mappings,
};
use crate::socket::messages_recv::parse_call_event;
use crate::socket::messages_send::{
    build_device_identity_node, group_sender_identity, is_exact_sender_device_jid,
    is_lid_family_jid, is_own_device_jid, parse_retry_receipt, sender_key_name_for_identity,
    should_include_device_identity,
};
use crate::socket::mex::{build_w_mex_query, parse_w_mex_result};
use crate::types::{
    AuthenticationCreds, BaileysEvent, ConnectionUpdate, Contact, DisconnectReason, GroupMetadata,
    GroupParticipantAction, GroupSetting, WAMessageKey, WAPresence,
};
use crate::utils::auth_utils::init_auth_creds;
use crate::utils::browser_utils::companion_platform_id;
use crate::utils::crypto::Curve;
use crate::utils::generics::{generate_md_tag_prefix, get_error_code_from_stream_error};
use crate::utils::message_retry_manager::{MessageRetryManager, DEFAULT_RECENT_MESSAGE_CACHE_SIZE};
use crate::utils::noise_handler::{NoiseFrame, NoiseHandler};
use crate::utils::proto_wire::{bytes_field, read_fields, WireValue};
use crate::utils::stanza_ack::build_ack_stanza;
use crate::utils::validate_connection::configure_successful_pairing;
use crate::utils::validate_connection::CertificateRoot;
use crate::wa_binary::S_WHATSAPP_NET;
use crate::wa_binary::{
    assert_node_error_free, encode_binary_node, get_binary_node_child, get_binary_node_children,
    BinaryNode, BinaryNodeContent,
};
use crate::wa_usync::{USyncQuery, USyncQueryResult};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};
use tokio::time::{timeout, Instant};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{tungstenite::client::IntoClientRequest, MaybeTlsStream, WebSocketStream};

/// Encodes a protobuf `HandshakeMessage { clientHello: { ephemeral } }`.
pub fn encode_client_hello(ephemeral_pub: &[u8]) -> Vec<u8> {
    let client_hello = bytes_field(1, ephemeral_pub);
    bytes_field(2, &client_hello)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedServerHello {
    pub ephemeral: Vec<u8>,
    pub static_encrypted: Vec<u8>,
    pub payload_encrypted: Vec<u8>,
}

/// Decodes a protobuf `HandshakeMessage { serverHello: { ephemeral, static, payload } }`.
pub fn decode_server_hello(bytes: &[u8]) -> Result<DecodedServerHello> {
    let mut server_hello = None;
    for f in read_fields(bytes)? {
        if f.field == 3 {
            if let WireValue::Bytes(b) = f.value {
                server_hello = Some(b);
            }
        }
    }
    let sh = server_hello.ok_or_else(|| BugleysError::boom(400, "missing serverHello field"))?;
    let mut ephemeral = None;
    let mut static_enc = None;
    let mut payload_enc = None;
    for f in read_fields(sh)? {
        match (f.field, f.value) {
            (1, WireValue::Bytes(b)) => ephemeral = Some(b.to_vec()),
            (2, WireValue::Bytes(b)) => static_enc = Some(b.to_vec()),
            (3, WireValue::Bytes(b)) => payload_enc = Some(b.to_vec()),
            _ => {}
        }
    }
    Ok(DecodedServerHello {
        ephemeral: ephemeral
            .ok_or_else(|| BugleysError::boom(400, "missing serverHello.ephemeral"))?,
        static_encrypted: static_enc
            .ok_or_else(|| BugleysError::boom(400, "missing serverHello.static"))?,
        payload_encrypted: payload_enc
            .ok_or_else(|| BugleysError::boom(400, "missing serverHello.payload"))?,
    })
}

/// Encodes a protobuf `HandshakeMessage { clientFinish: { static, payload } }`.
pub fn encode_client_finish(static_encrypted: &[u8], payload_encrypted: &[u8]) -> Vec<u8> {
    let mut cf = Vec::new();
    cf.extend_from_slice(&bytes_field(1, static_encrypted));
    cf.extend_from_slice(&bytes_field(2, payload_encrypted));
    bytes_field(4, &cf)
}

/// Core async WhatsApp Web socket client mirroring `makeWASocket` in `lib/Socket/index.js`.
pub struct WASocket {
    pub config: ConnectionConfig,
    pub creds: Arc<Mutex<AuthenticationCreds>>,
    pub signal_repository: Arc<SignalRepository>,
    pub pre_key_manager: Arc<Mutex<crate::utils::pre_key_manager::PreKeyManager>>,
    pub device_cache: Arc<DeviceCache>,
    pub retry_manager: Arc<MessageRetryManager>,
    noise: Arc<Mutex<NoiseHandler>>,
    tag_prefix: String,
    epoch: Arc<AtomicU64>,
    connection: Arc<Mutex<Option<Connection>>>,
    pending_queries: Arc<Mutex<HashMap<String, oneshot::Sender<BinaryNode>>>>,
    pub(super) event_tx: broadcast::Sender<BaileysEvent>,
    get_message: Arc<std::sync::Mutex<Option<GetMessageCallback>>>,
    sender_key_memory: Arc<std::sync::Mutex<HashMap<String, HashSet<String>>>>,
    relay_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    retry_base_keys: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
}

pub type GetMessageFuture = Pin<Box<dyn Future<Output = Option<crate::proto::Message>> + Send>>;
pub type GetMessageCallback = Arc<dyn Fn(WAMessageKey) -> GetMessageFuture + Send + Sync>;

#[derive(Clone)]
struct SocketCore {
    config: ConnectionConfig,
    creds: Arc<Mutex<AuthenticationCreds>>,
    signal_repository: Arc<SignalRepository>,
    pre_key_manager: Arc<Mutex<crate::utils::pre_key_manager::PreKeyManager>>,
    device_cache: Arc<DeviceCache>,
    retry_manager: Arc<MessageRetryManager>,
    connection: Arc<Mutex<Option<Connection>>>,
    pending_queries: Arc<Mutex<HashMap<String, oneshot::Sender<BinaryNode>>>>,
    event_tx: broadcast::Sender<BaileysEvent>,
    tag_prefix: String,
    epoch: Arc<AtomicU64>,
    get_message: Arc<std::sync::Mutex<Option<GetMessageCallback>>>,
    sender_key_memory: Arc<std::sync::Mutex<HashMap<String, HashSet<String>>>>,
    relay_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    retry_base_keys: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
}

impl WASocket {
    pub fn new(config: ConnectionConfig, creds: Option<AuthenticationCreds>) -> Self {
        let creds = creds.unwrap_or_else(init_auth_creds);
        let next_pk = creds.next_pre_key_id;
        let ephemeral = Curve::generate_key_pair();
        let noise = NoiseHandler::new(ephemeral, &NOISE_WA_HEADER, creds.routing_info.clone());
        let (event_tx, _) = broadcast::channel(512);
        let max_retries = config.max_msg_retry_count;
        Self {
            config,
            creds: Arc::new(Mutex::new(creds)),
            signal_repository: Arc::new(SignalRepository::new()),
            pre_key_manager: Arc::new(Mutex::new(
                crate::utils::pre_key_manager::PreKeyManager::new(next_pk),
            )),
            device_cache: Arc::new(DeviceCache::new(default_cache_ttls::USER_DEVICES)),
            retry_manager: Arc::new(MessageRetryManager::new(
                max_retries,
                DEFAULT_RECENT_MESSAGE_CACHE_SIZE,
            )),
            noise: Arc::new(Mutex::new(noise)),
            tag_prefix: generate_md_tag_prefix(),
            epoch: Arc::new(AtomicU64::new(1)),
            connection: Arc::default(),
            pending_queries: Arc::new(Mutex::new(HashMap::new())),
            event_tx,
            get_message: Arc::new(std::sync::Mutex::new(None)),
            sender_key_memory: Arc::new(std::sync::Mutex::new(HashMap::new())),
            relay_locks: Arc::new(Mutex::new(HashMap::new())),
            retry_base_keys: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<BaileysEvent> {
        self.event_tx.subscribe()
    }

    pub fn generate_message_tag(&self) -> String {
        self.core().generate_message_tag()
    }

    /// Exports all 1:1 Signal sessions, group SenderKeys, and one-time PreKeys for durable storage.
    pub async fn export_signal_state(&self) -> crate::signal::SignalStateSnapshot {
        crate::signal::SignalStateSnapshot {
            sessions: self.signal_repository.session_store.lock().await.clone(),
            groups: self.signal_repository.group_store.lock().await.clone(),
            pre_keys: self.pre_key_manager.lock().await.clone(),
        }
    }

    /// Restores persisted 1:1 Signal sessions, group SenderKeys, and one-time PreKeys.
    pub async fn import_signal_state(&self, snapshot: crate::signal::SignalStateSnapshot) {
        *self.signal_repository.session_store.lock().await = snapshot.sessions;
        *self.signal_repository.group_store.lock().await = snapshot.groups;
        *self.pre_key_manager.lock().await = snapshot.pre_keys;
    }

    fn core(&self) -> SocketCore {
        SocketCore {
            config: self.config.clone(),
            creds: self.creds.clone(),
            signal_repository: self.signal_repository.clone(),
            pre_key_manager: self.pre_key_manager.clone(),
            device_cache: self.device_cache.clone(),
            retry_manager: self.retry_manager.clone(),
            connection: self.connection.clone(),
            pending_queries: self.pending_queries.clone(),
            event_tx: self.event_tx.clone(),
            tag_prefix: self.tag_prefix.clone(),
            epoch: self.epoch.clone(),
            get_message: self.get_message.clone(),
            sender_key_memory: self.sender_key_memory.clone(),
            relay_locks: self.relay_locks.clone(),
            retry_base_keys: self.retry_base_keys.clone(),
        }
    }

    pub fn set_get_message_callback(&self, callback: Option<GetMessageCallback>) {
        *self.get_message.lock().expect("lock poisoned") = callback;
    }

    fn dispatcher(&self) -> Dispatcher {
        Dispatcher {
            core: self.core(),
            platform: companion_platform_id(&self.config.browser),
        }
    }

    pub async fn handle_incoming_node(&self, node: BinaryNode) -> Option<BinaryNode> {
        self.handle_incoming_node_replies(node)
            .await
            .into_iter()
            .next()
    }

    pub async fn handle_incoming_node_replies(&self, node: BinaryNode) -> Vec<BinaryNode> {
        let dispatcher = self.dispatcher();
        match dispatcher.handle(node, true).await {
            Ok(replies) => replies,
            Err(error) => {
                dispatcher.closed(&error);
                Vec::new()
            }
        }
    }

    /// Runs the client half of the Noise XX handshake against a raw `ServerHello` protobuf frame,
    /// verifies the server certificate chain, encrypts the `ClientPayload` (login or registration),
    /// transitions to transport mode, and returns the encoded `ClientFinish` frame.
    pub async fn perform_handshake_response(
        &self,
        server_hello_bytes: &[u8],
        cert_root: crate::utils::validate_connection::CertificateRoot<'_>,
    ) -> Result<Vec<u8>> {
        let sh = decode_server_hello(server_hello_bytes)?;
        let creds = self.creds.lock().await.clone();
        let (encrypted_key, server_static_plain, cert_payload) = {
            let mut noise = self.noise.lock().await;
            noise.process_handshake_with_static(
                &sh.ephemeral,
                &sh.static_encrypted,
                &sh.payload_encrypted,
                &creds.noise_key,
            )?
        };

        // Verify certificate chain against the actual decrypted server static key
        crate::utils::validate_connection::verify_noise_certificate_chain(
            &cert_payload,
            &server_static_plain,
            cert_root,
        )?;

        let client_payload = if let Some(me) = &creds.me {
            crate::utils::validate_connection::generate_login_payload(&me.id, &self.config)?
        } else {
            crate::utils::validate_connection::generate_registration_payload(&creds, &self.config)
        };
        let encrypted_payload = self.noise.lock().await.encrypt(&client_payload)?;
        let finish_msg = encode_client_finish(&encrypted_key, &encrypted_payload);
        let framed = self.noise.lock().await.encode_frame(&finish_msg)?;
        self.noise.lock().await.finish_init()?;
        Ok(framed)
    }

    pub async fn connect(&self) -> Result<()> {
        self.connect_with_root(CertificateRoot::default()).await
    }

    async fn connect_with_root(&self, root: CertificateRoot<'_>) -> Result<()> {
        let mut slot = self.connection.lock().await;
        if slot.is_some() {
            return Err(BugleysError::boom(409, "Already connected"));
        }
        let dispatch = self.dispatcher();
        dispatch.update(ConnectionUpdate {
            connection: Some("connecting".into()),
            received_pending_notifications: Some(false),
            ..Default::default()
        });
        let limit = Duration::from_millis(self.config.connect_timeout_ms);
        let ws = match timeout(limit, self.open_transport(root))
            .await
            .unwrap_or_else(|_| Err(BugleysError::Timeout("WebSocket handshake".into())))
        {
            Ok(ws) => ws,
            Err(error) => {
                dispatch.closed(&error);
                return Err(error);
            }
        };
        let (tx, rx) = mpsc::channel(64);
        let owner = Arc::downgrade(&self.connection);
        let interval = Duration::from_millis(self.config.keep_alive_interval_ms);
        let noise = self.noise.clone();
        let task = tokio::spawn(async move {
            let error = dispatch
                .run(ws, noise, rx, interval)
                .await
                .err()
                .unwrap_or_else(closed);
            if let Some(owner) = owner.upgrade() {
                let mut slot = owner.lock().await;
                slot.take();
                dispatch.core.pending_queries.lock().await.clear();
                dispatch.closed(&error);
            }
        });
        *slot = Some(Connection { tx, task });
        Ok(())
    }

    async fn open_transport(&self, root: CertificateRoot<'_>) -> Result<Transport> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut request = self
            .config
            .wa_web_socket_url
            .as_str()
            .into_client_request()
            .map_err(ws_error)?;
        request
            .headers_mut()
            .insert("Origin", crate::defaults::DEFAULT_ORIGIN.parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(request)
            .await
            .map_err(ws_error)?;
        let ephemeral = Curve::generate_key_pair();
        let hello = encode_client_hello(&ephemeral.public);
        let routing = self.creds.lock().await.routing_info.clone();
        let mut noise = NoiseHandler::new(ephemeral, &NOISE_WA_HEADER, routing);
        ws.send(WsMessage::Binary(noise.encode_frame(&hello)?))
            .await
            .map_err(ws_error)?;
        while let Some(msg) = ws.next().await {
            match msg.map_err(ws_error)? {
                WsMessage::Binary(bytes) => {
                    let frames = noise.decode_frame(&bytes)?;
                    if frames.is_empty() {
                        continue;
                    }
                    let [NoiseFrame::Raw(server_hello)] = frames.as_slice() else {
                        return Err(BugleysError::boom(400, "Unexpected handshake frames"));
                    };
                    *self.noise.lock().await = noise;
                    let finish = self.perform_handshake_response(server_hello, root).await?;
                    ws.send(WsMessage::Binary(finish)).await.map_err(ws_error)?;
                    return Ok(ws);
                }
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
        Err(closed())
    }

    pub async fn end(&self, reason: Option<DisconnectReason>) {
        let mut slot = self.connection.lock().await;
        if let Some(connection) = slot.take() {
            connection.task.abort();
            let _ = connection.task.await;
        }
        self.pending_queries.lock().await.clear();
        self.dispatcher().closed(&BugleysError::boom(
            reason.unwrap_or(DisconnectReason::ConnectionClosed).code(),
            "Connection closed",
        ));
    }

    pub async fn send_raw_message(&self, data: &[u8]) -> Result<()> {
        self.core().send_raw_message(data).await
    }

    pub async fn send_node(&self, node: &BinaryNode) -> Result<()> {
        self.core().send_node(node).await
    }

    pub async fn send_ack(&self, node: &BinaryNode, error_code: Option<u16>) -> Result<()> {
        let me_id = self.creds.lock().await.me.as_ref().map(|c| c.id.clone());
        let ack = build_ack_stanza(node, error_code, me_id.as_deref());
        self.send_node(&ack).await
    }

    pub async fn query(&self, node: BinaryNode, timeout_ms: Option<u64>) -> Result<BinaryNode> {
        self.core().query(node, timeout_ms).await
    }

    pub async fn execute_usync_query(
        &self,
        usync: &USyncQuery,
    ) -> Result<Option<USyncQueryResult>> {
        self.core().execute_usync_query(usync).await
    }

    pub async fn execute_w_mex_query(
        &self,
        variables: &Value,
        query_id: &str,
        data_path: Option<&str>,
    ) -> Result<Value> {
        let tag = self.generate_message_tag();
        let node = build_w_mex_query(variables, query_id, &tag)?;
        let reply = self.query(node, None).await?;
        parse_w_mex_result(&reply, data_path)
    }

    pub async fn send_presence_update(
        &self,
        presence: WAPresence,
        to_jid: Option<&str>,
    ) -> Result<()> {
        let mut node = build_presence_update_node(presence, to_jid);
        let me = self.creds.lock().await.me.clone();
        if node.tag == "presence" {
            if let Some(name) = me.and_then(|m| m.name) {
                node = node.with_attr("name", name.replace('@', ""));
            }
            self.dispatcher().update(ConnectionUpdate {
                is_online: Some(presence == WAPresence::Available),
                ..Default::default()
            });
        } else {
            let to =
                to_jid.ok_or_else(|| BugleysError::boom(400, "Chat state requires a recipient"))?;
            if let Some(me) = me {
                let from = if crate::wa_binary::is_lid_user(to) {
                    me.lid
                } else {
                    Some(me.id)
                };
                if let Some(from) = from {
                    node = node.with_attr("from", from)
                }
            }
        }
        self.send_node(&node).await
    }

    pub async fn presence_subscribe(&self, to_jid: &str) -> Result<()> {
        self.send_node(
            &build_presence_subscribe_node(to_jid).with_attr("id", self.generate_message_tag()),
        )
        .await
    }

    pub async fn fetch_blocklist(&self) -> Result<BinaryNode> {
        self.query(build_fetch_blocklist_iq(&self.generate_message_tag()), None)
            .await
    }

    pub async fn update_block_status(&self, jid: &str, block: bool) -> Result<BinaryNode> {
        self.query(
            build_update_block_status_iq(&self.generate_message_tag(), jid, block),
            None,
        )
        .await
    }

    pub async fn fetch_privacy_settings(&self) -> Result<BinaryNode> {
        self.query(
            build_fetch_privacy_settings_iq(&self.generate_message_tag()),
            None,
        )
        .await
    }

    pub async fn update_profile_status(&self, status: &str) -> Result<BinaryNode> {
        self.query(
            build_profile_status_iq(&self.generate_message_tag(), status),
            None,
        )
        .await
    }

    pub async fn group_metadata(&self, jid: &str) -> Result<Option<GroupMetadata>> {
        self.core().group_metadata(jid).await
    }

    pub async fn group_create(
        &self,
        subject: &str,
        participants: &[String],
    ) -> Result<Option<GroupMetadata>> {
        let reply = self
            .query(
                build_group_create_iq(&self.generate_message_tag(), subject, participants),
                None,
            )
            .await?;
        self.read_metadata(&reply).map(Some)
    }

    pub async fn group_participants_update(
        &self,
        jid: &str,
        participants: &[String],
        action: GroupParticipantAction,
    ) -> Result<BinaryNode> {
        self.query(
            build_group_participants_update_iq(
                &self.generate_message_tag(),
                jid,
                participants,
                action,
            ),
            None,
        )
        .await
    }

    pub async fn group_setting_update(
        &self,
        jid: &str,
        setting: GroupSetting,
    ) -> Result<BinaryNode> {
        self.query(
            build_group_setting_update_iq(&self.generate_message_tag(), jid, setting),
            None,
        )
        .await
    }

    pub async fn group_update_subject(&self, jid: &str, subject: &str) -> Result<BinaryNode> {
        self.query(
            build_group_subject_iq(&self.generate_message_tag(), jid, subject),
            None,
        )
        .await
    }

    pub async fn group_leave(&self, jid: &str) -> Result<BinaryNode> {
        self.query(
            build_group_leave_iq(&self.generate_message_tag(), jid),
            None,
        )
        .await
    }

    pub async fn community_link_group(
        &self,
        community_jid: &str,
        group_jid: &str,
    ) -> Result<BinaryNode> {
        self.query(
            build_community_link_group_iq(&self.generate_message_tag(), community_jid, group_jid),
            None,
        )
        .await
    }

    pub async fn get_catalog(
        &self,
        jid: &str,
        limit: u32,
        width: u32,
        height: u32,
    ) -> Result<BinaryNode> {
        self.query(
            build_business_catalog_iq(&self.generate_message_tag(), jid, limit, width, height),
            None,
        )
        .await
    }

    pub async fn report_message(
        &self,
        msg_id: &str,
        from_jid: &str,
        reason: &str,
    ) -> Result<BinaryNode> {
        let iq = build_report_message_iq(&self.generate_message_tag(), msg_id, from_jid, reason)?;
        self.query(iq, None).await
    }

    /// Requests an 8-character WhatsApp companion pairing code for `phone_number` (digits, e.g. `"50412345678"`).
    /// Mirrors `requestPairingCode` in `lib/Socket/socket.js`.
    pub async fn request_pairing_code(
        &self,
        phone_number: &str,
        custom_pairing_code: Option<&str>,
    ) -> Result<String> {
        let pairing_code = custom_pairing_code
            .unwrap_or(crate::utils::pairing_code::DEFAULT_PAIRING_CODE)
            .to_string();
        if pairing_code.len() != 8 {
            return Err(BugleysError::InvalidArgument(
                "Custom pairing code must be exactly 8 chars".into(),
            ));
        }
        let digits: String = phone_number
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if digits.is_empty() {
            return Err(BugleysError::InvalidArgument(
                "Phone number must contain digits".into(),
            ));
        }

        let me = Contact {
            id: crate::wa_binary::jid_encode(&digits, "s.whatsapp.net", None, None),
            lid: None,
            phone_number: None,
            name: Some("~".to_string()),
            notify: None,
            verified_name: None,
            img_url: None,
            status: None,
        };

        let (previous_me, previous_code, iq) = {
            let mut creds = self.creds.lock().await;
            let prev_me = creds.me.clone();
            let prev_code = creds.pairing_code.clone();
            creds.pairing_code = Some(pairing_code.clone());
            creds.me = Some(me.clone());
            let iq = crate::utils::pairing_code::build_companion_hello_iq(
                &self.generate_message_tag(),
                &me.id,
                &pairing_code,
                &creds,
                &self.config.browser,
            )?;
            (prev_me, prev_code, iq)
        };
        let _ = self.event_tx.send(BaileysEvent::CredsUpdate);

        if let Err(err) = self.query(iq, None).await {
            let mut creds = self.creds.lock().await;
            if creds.pairing_code.as_deref() == Some(pairing_code.as_str())
                && creds.me.as_ref().map(|c| c.id.as_str()) == Some(me.id.as_str())
            {
                creds.pairing_code = previous_code;
                creds.me = previous_me;
                drop(creds);
                let _ = self.event_tx.send(BaileysEvent::CredsUpdate);
            }
            return Err(err);
        }

        Ok(pairing_code)
    }

    /// Queries the number of available one-time pre-keys currently held by WhatsApp for this device.
    pub async fn get_available_pre_key_count(&self) -> Result<usize> {
        let iq = BinaryNode::new("iq")
            .with_attr("id", self.generate_message_tag())
            .with_attr("xmlns", "encrypt")
            .with_attr("type", "get")
            .with_attr("to", S_WHATSAPP_NET)
            .with_children(vec![BinaryNode::new("count")]);
        let reply = self.query(iq, None).await?;
        let count = get_binary_node_child(&reply, "count")
            .and_then(|c| c.attr("value"))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        Ok(count)
    }

    /// Uploads a batch of one-time Signal pre-keys if the server count is at or below
    /// `MIN_PREKEY_COUNT` or if the local pre-key store has none persisted yet.
    /// Mirrors `uploadPreKeysToServerIfRequired` in `lib/Socket/socket.js`.
    pub async fn upload_pre_keys_if_required(&self) -> Result<usize> {
        let server_count = self.get_available_pre_key_count().await?;
        let local_empty = self.pre_key_manager.lock().await.pre_keys.is_empty();
        if server_count <= crate::defaults::MIN_PREKEY_COUNT || local_empty {
            let uploaded = self
                .upload_pre_keys(crate::defaults::INITIAL_PREKEY_COUNT)
                .await?;
            return Ok(uploaded.len());
        }
        Ok(0)
    }

    /// Sends `<iq xmlns="passive" type="set"><active/></iq>` (or `<passive/>`).
    /// When `mode == "active"`, ensures initial Signal pre-keys are uploaded first (non-fatal on error).
    pub async fn send_passive_iq(&self, mode: &str) -> Result<BinaryNode> {
        if mode == "active" {
            let _ = self.upload_pre_keys_if_required().await;
        }
        let iq = BinaryNode::new("iq")
            .with_attr("to", S_WHATSAPP_NET)
            .with_attr("xmlns", "passive")
            .with_attr("type", "set")
            .with_attr("id", self.generate_message_tag())
            .with_children(vec![BinaryNode::new(mode)]);
        self.query(iq, None).await
    }

    /// Generates and uploads `count` one-time Signal pre-keys to WhatsApp.
    pub async fn upload_pre_keys(&self, count: usize) -> Result<Vec<(u32, crate::types::KeyPair)>> {
        let (reg_id, identity_pub, signed_pre_key, generated) = {
            let mut creds = self.creds.lock().await;
            let mut generated = Vec::with_capacity(count);
            for _ in 0..count {
                let id = creds.next_pre_key_id;
                creds.next_pre_key_id += 1;
                generated.push((id, Curve::generate_key_pair()));
            }
            creds.first_unuploaded_pre_key_id = creds.next_pre_key_id;
            (
                creds.registration_id,
                creds.signed_identity_key.public.clone(),
                creds.signed_pre_key.clone(),
                generated,
            )
        };

        let key_nodes: Vec<BinaryNode> = generated
            .iter()
            .map(|(id, kp)| {
                BinaryNode::new("key").with_children(vec![
                    BinaryNode::new("id")
                        .with_bytes(crate::utils::generics::encode_big_endian(u64::from(*id), 3)),
                    BinaryNode::new("value").with_bytes(kp.public.clone()),
                ])
            })
            .collect();

        let skey_node = BinaryNode::new("skey").with_children(vec![
            BinaryNode::new("id").with_bytes(crate::utils::generics::encode_big_endian(
                u64::from(signed_pre_key.key_id),
                3,
            )),
            BinaryNode::new("value").with_bytes(signed_pre_key.key_pair.public),
            BinaryNode::new("signature").with_bytes(signed_pre_key.signature),
        ]);

        let iq = BinaryNode::new("iq")
            .with_attr("xmlns", "encrypt")
            .with_attr("type", "set")
            .with_attr("to", S_WHATSAPP_NET)
            .with_attr("id", self.generate_message_tag())
            .with_children(vec![
                BinaryNode::new("registration").with_bytes(
                    crate::utils::generics::encode_big_endian(u64::from(reg_id), 4),
                ),
                BinaryNode::new("type").with_bytes(crate::defaults::KEY_BUNDLE_TYPE.to_vec()),
                BinaryNode::new("identity").with_bytes(identity_pub),
                BinaryNode::new("list").with_children(key_nodes),
                skey_node,
            ]);
        self.query(iq, None).await?;
        {
            let mut pkm = self.pre_key_manager.lock().await;
            for (id, kp) in &generated {
                pkm.pre_keys.insert(*id, kp.clone());
                if *id >= pkm.next_pre_key_id {
                    pkm.next_pre_key_id = id + 1;
                }
            }
        }
        let _ = self.event_tx.send(BaileysEvent::CredsUpdate);
        Ok(generated)
    }

    /// Queries USync `devices` for the given user JIDs, caching results in [`DeviceCache`].
    pub async fn get_usync_devices(&self, jids: &[String], use_cache: bool) -> Result<Vec<String>> {
        self.core().get_usync_devices(jids, use_cache).await
    }

    /// Ensures Signal 1:1 sessions exist for all `jids`, fetching missing PreKeyBundles from WhatsApp.
    pub async fn assert_sessions(&self, jids: &[String], force: bool) -> Result<bool> {
        self.core().assert_sessions(jids, force).await
    }

    /// Checks whether the given phone numbers are registered on WhatsApp.
    pub async fn on_whatsapp(&self, phones: &[&str]) -> Result<Vec<(String, bool)>> {
        let mut query = USyncQuery::new().with_contact_protocol(None);
        for phone in phones {
            let formatted = if phone.starts_with('+') {
                (*phone).to_string()
            } else {
                format!("+{phone}")
            };
            query = query.with_user(crate::wa_usync::USyncUser::new().with_phone(formatted));
        }
        let mut out = Vec::new();
        if let Some(res) = self.execute_usync_query(&query).await? {
            for entry in res.list {
                if let Some(id) = entry.get("id").and_then(Value::as_str) {
                    let exists = entry
                        .get("contact")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    out.push((id.to_string(), exists));
                }
            }
        }
        Ok(out)
    }

    /// Requests fresh media upload/download connection hosts from WhatsApp (`w:m`).
    pub async fn refresh_media_conn(&self) -> Result<crate::socket::MediaConnInfo> {
        let reply = self
            .query(
                crate::socket::build_refresh_media_conn_iq(&self.generate_message_tag()),
                None,
            )
            .await?;
        crate::socket::parse_media_conn_response(&reply)
            .ok_or_else(|| BugleysError::boom(502, "Invalid media_conn response"))
    }

    /// Encrypts and uploads raw media bytes to WhatsApp's MMS servers via `refresh_media_conn`.
    pub async fn upload_media(
        &self,
        plaintext: &[u8],
        media_type: &str,
    ) -> Result<crate::utils::messages_media::UploadedMedia> {
        let conn = self.refresh_media_conn().await?;
        crate::utils::messages_media::upload_encrypted_media(plaintext, media_type, &conn).await
    }

    /// Convenience helper to send a plain text conversation message end-to-end encrypted.
    pub async fn send_text(&self, jid: &str, text: &str) -> Result<String> {
        self.send_message(jid, crate::proto::Message::text(text))
            .await
    }

    /// Sends a [`crate::proto::Message`] end-to-end encrypted to a 1:1 user or group JID.
    /// Returns the generated WhatsApp message ID.
    pub async fn send_message(&self, jid: &str, message: crate::proto::Message) -> Result<String> {
        self.relay_message(jid, &message, None).await
    }

    /// Encrypts and relays a [`crate::proto::Message`] to all recipient devices (1:1 or `@g.us` group).
    pub async fn relay_message(
        &self,
        jid: &str,
        message: &crate::proto::Message,
        custom_id: Option<&str>,
    ) -> Result<String> {
        let (msg_id, _) = self
            .core()
            .relay_internal(
                jid,
                message,
                RelayRequest {
                    custom_id: custom_id.map(ToString::to_string),
                    participant: None,
                    send: true,
                },
            )
            .await?;
        Ok(msg_id)
    }

    /// Send a proto.Message using protobuf JSON (base64 bytes, numeric enums).
    pub async fn send_proto_json(&self, jid: &str, value: &Value) -> Result<String> {
        self.send_message(jid, crate::proto::Message::from_proto_json(value)?)
            .await
    }

    /// Sends a WAM metrics binary buffer (`w:stats`).
    pub async fn send_wam_buffer(&self, wam_buffer: &[u8]) -> Result<BinaryNode> {
        let iq = BinaryNode::new("iq")
            .with_attr("to", S_WHATSAPP_NET)
            .with_attr("id", self.generate_message_tag())
            .with_attr("xmlns", "w:stats")
            .with_children(vec![BinaryNode::new("add")
                .with_attr(
                    "t",
                    crate::utils::generics::unix_timestamp_seconds().to_string(),
                )
                .with_bytes(wam_buffer.to_vec())]);
        self.query(iq, None).await
    }

    /// Logs out the companion device from WhatsApp and closes the connection.
    pub async fn logout(&self, reason: Option<&str>) -> Result<()> {
        let jid = self.creds.lock().await.me.as_ref().map(|m| m.id.clone());
        if let Some(jid) = jid {
            let iq = BinaryNode::new("iq")
                .with_attr("to", S_WHATSAPP_NET)
                .with_attr("type", "set")
                .with_attr("id", self.generate_message_tag())
                .with_attr("xmlns", "md")
                .with_children(vec![BinaryNode::new("remove-companion-device")
                    .with_attr("jid", jid)
                    .with_attr("reason", reason.unwrap_or("user_initiated"))]);
            let _ = self.query(iq, Some(10_000)).await;
        }
        self.end(Some(DisconnectReason::LoggedOut)).await;
        Ok(())
    }
}

impl SocketCore {
    pub fn generate_message_tag(&self) -> String {
        let n = self.epoch.fetch_add(1, Ordering::Relaxed);
        format!("{}{n}", self.tag_prefix)
    }

    pub async fn send_raw_message(&self, data: &[u8]) -> Result<()> {
        if data.len() >= (1 << 24) - 16 {
            return Err(BugleysError::InvalidArgument("Frame too large".into()));
        }
        let tx = self
            .connection
            .lock()
            .await
            .as_ref()
            .ok_or_else(closed)?
            .tx
            .clone();
        tx.send(data.to_vec()).await.map_err(|_| closed())
    }

    pub async fn send_node(&self, node: &BinaryNode) -> Result<()> {
        let encoded = encode_binary_node(node)?;
        self.send_raw_message(&encoded).await
    }

    pub async fn query(&self, mut node: BinaryNode, timeout_ms: Option<u64>) -> Result<BinaryNode> {
        let tag = node.attr("id").map(ToString::to_string).unwrap_or_else(|| {
            let t = self.generate_message_tag();
            node.attrs.insert("id".to_string(), t.clone());
            t
        });
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending_queries.lock().await;
            pending.retain(|_, sender| !sender.is_closed());
            if pending.contains_key(&tag) {
                return Err(BugleysError::boom(409, "Duplicate query id"));
            }
            pending.insert(tag.clone(), tx);
        }
        if let Err(e) = self.send_node(&node).await {
            self.pending_queries.lock().await.remove(&tag);
            return Err(e);
        }
        let timeout =
            Duration::from_millis(timeout_ms.unwrap_or(self.config.default_query_timeout_ms));
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => {
                assert_node_error_free(&reply)?;
                Ok(reply)
            }
            Ok(Err(_)) => Err(BugleysError::boom(
                DisconnectReason::ConnectionClosed.code(),
                "Connection Closed",
            )),
            Err(_) => {
                self.pending_queries.lock().await.remove(&tag);
                Err(BugleysError::Timeout(format!("Query {tag} timed out")))
            }
        }
    }

    pub async fn execute_usync_query(
        &self,
        usync: &USyncQuery,
    ) -> Result<Option<USyncQueryResult>> {
        let tag = self.generate_message_tag();
        let node = usync.to_iq_node(&tag);
        let reply = self.query(node, None).await?;
        usync.parse_usync_query_result(&reply)
    }

    fn read_metadata(&self, reply: &BinaryNode) -> Result<GroupMetadata> {
        let meta = extract_group_metadata(reply)
            .ok_or_else(|| BugleysError::boom(502, "Missing group or group id"))?;
        learn_group_mappings(&self.signal_repository, &meta);
        Ok(meta)
    }

    pub async fn group_metadata(&self, jid: &str) -> Result<Option<GroupMetadata>> {
        let reply = self
            .query(
                build_group_metadata_iq(&self.generate_message_tag(), jid),
                None,
            )
            .await?;
        self.read_metadata(&reply).map(Some)
    }

    pub async fn get_usync_devices(&self, jids: &[String], use_cache: bool) -> Result<Vec<String>> {
        let mut device_jids = Vec::new();
        let mut to_fetch = Vec::new();

        for jid in jids {
            let Some(decoded) = crate::wa_binary::jid_decode(jid) else {
                continue;
            };
            if use_cache {
                if let Some(cached) = self
                    .device_cache
                    .get(&format!("{}@{}", decoded.user, decoded.server))
                {
                    for d in cached {
                        device_jids.push(crate::wa_binary::jid_encode(
                            &d.user,
                            &d.server,
                            if d.device == 0 { None } else { Some(d.device) },
                            None,
                        ));
                    }
                    continue;
                }
            }
            to_fetch.push(crate::wa_binary::jid_normalized_user(jid));
        }

        if !to_fetch.is_empty() {
            let mut query = USyncQuery::new()
                .with_context("message")
                .with_device_protocol()
                .with_lid_protocol();
            for jid in &to_fetch {
                query = query.with_user(crate::wa_usync::USyncUser::new().with_id(jid.clone()));
            }
            if let Some(res) = self.execute_usync_query(&query).await? {
                for entry in res.list {
                    let Some(id) = entry.get("id").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(decoded) = crate::wa_binary::jid_decode(id) else {
                        continue;
                    };
                    if let Some(lid) = entry.get("lid").and_then(Value::as_str) {
                        if !lid.is_empty() {
                            self.signal_repository
                                .lid_mapping
                                .store_lid_pn_mappings(&[(id.to_string(), lid.to_string())]);
                        }
                    }
                    let mut cached_list = Vec::new();
                    if let Some(dev_list) = entry
                        .get("devices")
                        .and_then(|d| d.get("deviceList"))
                        .and_then(Value::as_array)
                    {
                        for dev in dev_list {
                            let dev_id = dev.get("id").and_then(Value::as_u64).unwrap_or(0) as u16;
                            let is_hosted = dev
                                .get("isHosted")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let server = if is_hosted {
                                if decoded.server == "lid" {
                                    "hosted.lid"
                                } else {
                                    "hosted"
                                }
                            } else {
                                &decoded.server
                            };
                            cached_list.push(crate::socket::CachedDevice {
                                user: decoded.user.clone(),
                                device: dev_id,
                                server: server.to_string(),
                            });
                            device_jids.push(crate::wa_binary::jid_encode(
                                &decoded.user,
                                server,
                                if dev_id == 0 { None } else { Some(dev_id) },
                                None,
                            ));
                        }
                    }
                    if !cached_list.is_empty() {
                        self.device_cache
                            .set(&format!("{}@{}", decoded.user, decoded.server), cached_list);
                    }
                }
            }
        }

        Ok(device_jids)
    }

    pub async fn assert_sessions(&self, jids: &[String], force: bool) -> Result<bool> {
        let mut missing = Vec::new();
        {
            let store = self.signal_repository.session_store.lock().await;
            for jid in jids {
                let addr = crate::signal::jid_to_signal_protocol_address(jid);
                if force || store.get(&addr).is_none() {
                    missing.push(jid.clone());
                }
            }
        }
        if missing.is_empty() {
            return Ok(false);
        }

        let iq = crate::socket::build_fetch_prekeys_iq(&self.generate_message_tag(), &missing);
        let reply = self.query(iq, None).await?;
        let bundles = crate::signal::parse_e2e_session_bundles(&reply)?;
        let local_id = self.creds.lock().await.signed_identity_key.clone();

        let mut store = self.signal_repository.session_store.lock().await;
        for (jid, bundle) in bundles {
            let addr = crate::signal::jid_to_signal_protocol_address(&jid);
            let session = crate::signal::DoubleRatchetSession::init_outgoing(&local_id, &bundle)?;
            store.insert(addr, session);
        }
        Ok(true)
    }
}

struct RelayRequest {
    custom_id: Option<String>,
    participant: Option<(String, usize)>,
    send: bool,
}

fn message_media_type(message: &crate::proto::Message) -> Option<&'static str> {
    let norm = message.normalize();
    if let Some(kind) = crate::proto::schema::media_type(&norm.extra_content()) {
        return Some(kind);
    }
    if norm.image_message.is_some() {
        Some("image")
    } else if norm.video_message.is_some() {
        Some(
            if norm
                .video_message
                .as_ref()
                .is_some_and(|v| v.gif_playback == Some(true))
            {
                "gif"
            } else {
                "video"
            },
        )
    } else if norm.audio_message.is_some() {
        Some(
            if norm
                .audio_message
                .as_ref()
                .is_some_and(|a| a.ptt == Some(true))
            {
                "ptt"
            } else {
                "audio"
            },
        )
    } else if norm.document_message.is_some() {
        Some("document")
    } else {
        None
    }
}

fn message_stanza_type(message: &crate::proto::Message) -> &'static str {
    let extra = message.normalize().extra_content();
    let content = crate::proto::schema::content(&extra);
    let secret = content["secretEncryptedMessage"]["secretEncType"].as_i64();
    if message.normalize().reaction_message.is_some() || content.get("encReactionMessage").is_some()
    {
        "reaction"
    } else if matches!(secret, Some(4 | 5))
        || content.as_object().is_some_and(|v| {
            v.keys()
                .any(|k| k.starts_with("pollCreationMessage") || k == "pollUpdateMessage")
        })
    {
        "poll"
    } else if secret == Some(1)
        || content.get("eventMessage").is_some()
        || content.get("encEventResponseMessage").is_some()
    {
        "event"
    } else if message_media_type(message).is_some() {
        "media"
    } else {
        "text"
    }
}

fn is_bot_device(jid: &str) -> bool {
    crate::wa_binary::is_jid_meta_ai(jid) || crate::wa_binary::is_jid_bot(jid)
}

impl SocketCore {
    async fn relay_lock(&self, jid: &str) -> Arc<Mutex<()>> {
        let mut locks = self.relay_locks.lock().await;
        locks
            .entry(jid.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn sender_key_memory_key(group_jid: &str, identity_jid: &str) -> String {
        format!(
            "{group_jid}\0{}",
            crate::wa_binary::jid_normalized_user(identity_jid)
        )
    }

    fn device_forms(&self, device_jid: &str) -> Vec<String> {
        let mut forms = vec![device_jid.to_string()];
        let normalized = crate::wa_binary::jid_normalized_user(device_jid);
        if !normalized.is_empty() && !forms.contains(&normalized) {
            forms.push(normalized);
        }
        let alt = if is_lid_family_jid(device_jid) {
            self.signal_repository
                .lid_mapping
                .get_pn_for_lid(device_jid)
        } else {
            self.signal_repository
                .lid_mapping
                .get_lid_for_pn(device_jid)
        };
        if let Some(alt) = alt {
            let with_device =
                crate::wa_binary::transfer_device(device_jid, &alt).unwrap_or_else(|| alt.clone());
            for form in [with_device, crate::wa_binary::jid_normalized_user(&alt)] {
                if !form.is_empty() && !forms.contains(&form) {
                    forms.push(form);
                }
            }
        }
        forms
    }

    fn sender_key_memory_has(&self, group_jid: &str, identity_jid: &str, device_jid: &str) -> bool {
        let key = Self::sender_key_memory_key(group_jid, identity_jid);
        let forms = self.device_forms(device_jid);
        let memory = self.sender_key_memory.lock().expect("lock poisoned");
        memory
            .get(&key)
            .is_some_and(|devices| forms.iter().any(|form| devices.contains(form)))
    }

    fn sender_key_memory_mark(&self, group_jid: &str, identity_jid: &str, device_jids: &[String]) {
        if device_jids.is_empty() {
            return;
        }
        let key = Self::sender_key_memory_key(group_jid, identity_jid);
        let mut memory = self.sender_key_memory.lock().expect("lock poisoned");
        let entry = memory.entry(key).or_default();
        for device_jid in device_jids {
            entry.insert(device_jid.clone());
        }
    }

    fn forget_sender_key_memory(&self, group_jid: &str, participant: &str) {
        let forms = self.device_forms(participant);
        let has_alt = forms.len() > 2;
        let prefix = format!("{group_jid}\0");
        let mut memory = self.sender_key_memory.lock().expect("lock poisoned");
        let mut removed = false;
        let mut any_tracked = false;
        for (key, devices) in memory.iter_mut() {
            if !key.starts_with(&prefix) {
                continue;
            }
            if !devices.is_empty() {
                any_tracked = true;
            }
            for form in &forms {
                removed |= devices.remove(form);
            }
        }
        if !removed && any_tracked && !has_alt {
            for (key, devices) in memory.iter_mut() {
                if key.starts_with(&prefix) {
                    devices.clear();
                }
            }
        }
    }

    async fn encrypt_participant_node(
        &self,
        creds: &AuthenticationCreds,
        device_jid: &str,
        message: &crate::proto::Message,
        mediatype: Option<&str>,
    ) -> Option<(BinaryNode, &'static str)> {
        let (enc_type, ciphertext) = crate::socket::e2e::encrypt_message_for_device(
            &self.signal_repository,
            creds,
            device_jid,
            message,
        )
        .await
        .ok()?;
        Some((
            crate::socket::build_participant_enc_node(device_jid, enc_type, &ciphertext, mediatype),
            enc_type,
        ))
    }

    fn cache_recent_message(&self, jid: &str, msg_id: &str, message: &crate::proto::Message) {
        if !self.config.enable_recent_message_cache {
            return;
        }
        let remote = if crate::wa_binary::is_jid_group(jid) {
            jid.to_string()
        } else {
            crate::wa_binary::jid_normalized_user(jid)
        };
        self.retry_manager.add_recent_message(
            &remote,
            msg_id,
            serde_json::to_value(message).unwrap_or(Value::Null),
        );
    }

    async fn relay_internal(
        &self,
        jid: &str,
        message: &crate::proto::Message,
        request: RelayRequest,
    ) -> Result<(String, BinaryNode)> {
        let lock = if crate::wa_binary::is_jid_group(jid)
            || crate::wa_binary::is_jid_status_broadcast(jid)
        {
            Some(self.relay_lock(jid).await)
        } else {
            None
        };
        let _guard = match &lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        let creds = self.creds.lock().await.clone();
        let me_id = creds.me.as_ref().map(|m| m.id.clone());
        let me_lid = creds.me.as_ref().and_then(|m| m.lid.clone());
        let msg_id = request
            .custom_id
            .clone()
            .unwrap_or_else(|| crate::utils::generics::generate_message_id_v2(me_id.as_deref()));
        let (stanza, memory_mark) = if let Some((participant, count)) = &request.participant {
            let stanza = self
                .relay_retry_resend(
                    jid,
                    message,
                    &msg_id,
                    participant,
                    *count,
                    &creds,
                    me_id.as_deref(),
                    me_lid.as_deref(),
                )
                .await?;
            (stanza, None)
        } else if crate::wa_binary::is_jid_group(jid) {
            self.relay_group(
                jid,
                message,
                &msg_id,
                &creds,
                me_id.as_deref(),
                me_lid.as_deref(),
            )
            .await?
        } else {
            let stanza = self
                .relay_dm(
                    jid,
                    message,
                    &msg_id,
                    &creds,
                    me_id.as_deref(),
                    me_lid.as_deref(),
                )
                .await?;
            (stanza, None)
        };
        if request.participant.is_none() {
            self.cache_recent_message(jid, &msg_id, message);
        }
        if request.send {
            self.send_node(&stanza).await?;
        }
        if let Some((identity, devices)) = memory_mark {
            self.sender_key_memory_mark(jid, &identity, &devices);
        }
        Ok((msg_id, stanza))
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay_group(
        &self,
        jid: &str,
        message: &crate::proto::Message,
        msg_id: &str,
        creds: &AuthenticationCreds,
        me_id: Option<&str>,
        me_lid: Option<&str>,
    ) -> Result<(BinaryNode, Option<(String, Vec<String>)>)> {
        let meta = self.group_metadata(jid).await?;
        let addressing_mode = meta
            .as_ref()
            .and_then(|m| m.addressing_mode.clone())
            .unwrap_or_else(|| "lid".to_string());
        let identity = group_sender_identity(&addressing_mode, me_id, me_lid)
            .ok_or_else(|| BugleysError::boom(401, "Missing own identity for group send"))?;
        let fallback_device = me_id
            .and_then(crate::wa_binary::jid_decode)
            .and_then(|d| d.device)
            .map(u32::from)
            .unwrap_or(0);
        let sk_name = sender_key_name_for_identity(jid, &identity, fallback_device);
        let participants: Vec<String> = meta
            .as_ref()
            .map(|m| m.participants.iter().map(|p| p.id.clone()).collect())
            .unwrap_or_default();
        let devices = self.get_usync_devices(&participants, true).await?;
        let sender_device = sk_name.sender_device;
        let devices: Vec<String> = devices
            .into_iter()
            .filter(|device| {
                !is_bot_device(device)
                    && !(crate::wa_binary::jid_decode(device)
                        .and_then(|d| d.device)
                        .map(u32::from)
                        .unwrap_or(0)
                        == sender_device
                        && is_own_device_jid(device, me_id, me_lid))
            })
            .collect();
        let (skmsg_bytes, dist_wire) = {
            let mut gstore = self.signal_repository.group_store.lock().await;
            let dist = match gstore.distribution_for(&sk_name) {
                Some(dist) => dist,
                None => gstore.create_distribution(&sk_name),
            };
            let dist_wire = crate::signal::encode_sender_key_distribution_wire(&dist);
            let padded = crate::utils::generics::write_random_pad_max_16(&message.encode());
            let enc = gstore.encrypt_wire(&sk_name, &padded)?;
            (enc, dist_wire)
        };
        let any_device_has_key = devices
            .iter()
            .any(|device| self.sender_key_memory_has(jid, &identity, device));
        let recipients: Vec<String> = devices
            .iter()
            .filter(|device| {
                !self.sender_key_memory_has(jid, &identity, device)
                    && !crate::wa_binary::is_hosted_lid_user(device)
                    && !crate::wa_binary::is_hosted_pn_user(device)
                    && crate::wa_binary::jid_decode(device)
                        .and_then(|d| d.device)
                        .unwrap_or(0)
                        != 99
            })
            .cloned()
            .collect();
        let mut children = Vec::new();
        let mut enc_types: Vec<&str> = Vec::new();
        let mut marked_devices = Vec::new();
        if !recipients.is_empty() {
            let session_error = self.assert_sessions(&recipients, false).await.err();
            let skdm_msg = crate::proto::Message {
                sender_key_distribution_message: Some(
                    crate::proto::SenderKeyDistributionMessageProto {
                        group_id: Some(jid.to_string()),
                        axolotl_sender_key_distribution_message: Some(dist_wire),
                    },
                ),
                ..Default::default()
            };
            let mut dist_nodes = Vec::new();
            for device_jid in &recipients {
                if let Some((node, enc_type)) = self
                    .encrypt_participant_node(creds, device_jid, &skdm_msg, None)
                    .await
                {
                    enc_types.push(enc_type);
                    marked_devices.push(device_jid.clone());
                    dist_nodes.push(node);
                }
            }
            if dist_nodes.is_empty() && !any_device_has_key {
                return Err(session_error.unwrap_or_else(|| {
                    BugleysError::boom(500, "All sender key distribution encryptions failed")
                }));
            }
            if !dist_nodes.is_empty() {
                children.push(BinaryNode::new("participants").with_children(dist_nodes));
            }
        }
        let mut sk_enc = BinaryNode::new("enc")
            .with_attr("v", "2")
            .with_attr("type", "skmsg")
            .with_bytes(skmsg_bytes);
        if let Some(mt) = message_media_type(message) {
            sk_enc = sk_enc.with_attr("mediatype", mt);
        }
        children.push(sk_enc);
        if should_include_device_identity(false, &enc_types) {
            if let Some(node) = build_device_identity_node(creds.account.as_ref()) {
                children.push(node);
            }
        }
        let mut stanza = BinaryNode::new("message")
            .with_attr("id", msg_id)
            .with_attr("to", jid)
            .with_attr("type", message_stanza_type(message))
            .with_attr("addressing_mode", addressing_mode);
        if let Some(expiration) = meta
            .as_ref()
            .and_then(|m| m.ephemeral_duration)
            .filter(|e| *e > 0)
        {
            stanza = stanza.with_attr("expiration", expiration.to_string());
        }
        let stanza = stanza.with_children(children);
        let memory_mark = if marked_devices.is_empty() {
            None
        } else {
            Some((identity, marked_devices))
        };
        Ok((stanza, memory_mark))
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay_dm(
        &self,
        jid: &str,
        message: &crate::proto::Message,
        msg_id: &str,
        creds: &AuthenticationCreds,
        me_id: Option<&str>,
        me_lid: Option<&str>,
    ) -> Result<BinaryNode> {
        let use_lid_identity = (crate::wa_binary::is_lid_user(jid)
            || crate::wa_binary::is_jid_meta_ai(jid))
            && me_lid.is_some();
        let own_identity = if use_lid_identity { me_lid } else { me_id };
        let mut target_users = vec![crate::wa_binary::jid_normalized_user(jid)];
        if let Some(own) = own_identity {
            let normalized_own = crate::wa_binary::jid_normalized_user(own);
            if !target_users.contains(&normalized_own) {
                target_users.push(normalized_own);
            }
        }
        let devices = self.get_usync_devices(&target_users, true).await?;
        let devices = if devices.is_empty() {
            vec![jid.to_string()]
        } else {
            devices
        };
        let mut me_recipients = Vec::new();
        let mut other_recipients = Vec::new();
        for device in devices {
            if is_exact_sender_device_jid(&device, me_id, me_lid) {
                continue;
            }
            if is_own_device_jid(&device, me_id, me_lid) {
                me_recipients.push(device);
            } else {
                other_recipients.push(device);
            }
        }
        let all_recipients: Vec<String> = me_recipients
            .iter()
            .chain(other_recipients.iter())
            .cloned()
            .collect();
        let session_error = self.assert_sessions(&all_recipients, false).await.err();
        let dsm_message = crate::proto::Message {
            device_sent_message: Some(crate::proto::DeviceSentMessage {
                destination_jid: Some(jid.to_string()),
                message: Some(Box::new(message.clone())),
                phash: None,
            }),
            message_context_info: message.message_context_info.clone(),
            ..Default::default()
        };
        let media_type = message_media_type(message);
        let mut participant_nodes = Vec::new();
        let mut enc_types: Vec<&str> = Vec::new();
        let mut other_nodes = 0usize;
        for device_jid in &me_recipients {
            if let Some((node, enc_type)) = self
                .encrypt_participant_node(creds, device_jid, &dsm_message, media_type)
                .await
            {
                enc_types.push(enc_type);
                participant_nodes.push(node);
            }
        }
        for device_jid in &other_recipients {
            if let Some((node, enc_type)) = self
                .encrypt_participant_node(creds, device_jid, message, media_type)
                .await
            {
                enc_types.push(enc_type);
                other_nodes += 1;
                participant_nodes.push(node);
            }
        }
        if participant_nodes.is_empty() || (!other_recipients.is_empty() && other_nodes == 0) {
            return Err(
                session_error.unwrap_or_else(|| BugleysError::boom(500, "All encryptions failed"))
            );
        }
        let mut children = vec![BinaryNode::new("participants").with_children(participant_nodes)];
        if should_include_device_identity(false, &enc_types) {
            if let Some(node) = build_device_identity_node(creds.account.as_ref()) {
                children.push(node);
            }
        }
        let mut stanza = BinaryNode::new("message")
            .with_attr("id", msg_id)
            .with_attr("to", jid)
            .with_attr("type", message_stanza_type(message));
        stanza = self.with_peer_recipient_attrs(stanza, jid, me_id, me_lid);
        Ok(stanza.with_children(children))
    }

    fn with_peer_recipient_attrs(
        &self,
        stanza: BinaryNode,
        jid: &str,
        me_id: Option<&str>,
        me_lid: Option<&str>,
    ) -> BinaryNode {
        if crate::wa_binary::is_lid_user(jid) {
            let peer_pn =
                if me_lid.is_some_and(|lid| crate::wa_binary::are_jids_same_user(jid, lid)) {
                    me_id.map(ToString::to_string)
                } else {
                    self.signal_repository.lid_mapping.get_pn_for_lid(jid)
                };
            if let Some(pn) = peer_pn {
                let normalized = crate::wa_binary::jid_normalized_user(&pn);
                if crate::wa_binary::is_pn_user(&normalized) {
                    return stanza.with_attr("peer_recipient_pn", normalized);
                }
            }
        } else if crate::wa_binary::is_pn_user(&crate::wa_binary::jid_normalized_user(jid)) {
            let peer_lid = if me_id.is_some_and(|id| crate::wa_binary::are_jids_same_user(jid, id))
            {
                me_lid.map(ToString::to_string)
            } else {
                self.signal_repository.lid_mapping.get_lid_for_pn(jid)
            };
            if let Some(lid) = peer_lid {
                let normalized = crate::wa_binary::jid_normalized_user(&lid);
                if crate::wa_binary::is_lid_user(&normalized) {
                    return stanza.with_attr("peer_recipient_lid", normalized);
                }
            }
        }
        stanza
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay_retry_resend(
        &self,
        jid: &str,
        message: &crate::proto::Message,
        msg_id: &str,
        participant: &str,
        count: usize,
        creds: &AuthenticationCreds,
        me_id: Option<&str>,
        me_lid: Option<&str>,
    ) -> Result<BinaryNode> {
        let is_group = crate::wa_binary::is_jid_group(jid);
        let is_me = is_own_device_jid(participant, me_id, me_lid);
        let mut message_to_send = message.clone();
        if is_group {
            let fallback_device = me_id
                .and_then(crate::wa_binary::jid_decode)
                .and_then(|d| d.device)
                .map(u32::from)
                .unwrap_or(0);
            let mut identities: Vec<&str> = Vec::new();
            if let Some(lid) = me_lid {
                identities.push(lid);
            }
            if let Some(id) = me_id {
                identities.push(id);
            }
            let mut chosen = None;
            {
                let gstore = self.signal_repository.group_store.lock().await;
                for identity in &identities {
                    let name = sender_key_name_for_identity(jid, identity, fallback_device);
                    if let Some(dist) = gstore.distribution_for(&name) {
                        let has_key = self.sender_key_memory_has(jid, identity, participant);
                        if has_key {
                            chosen = Some(dist);
                            break;
                        }
                        if chosen.is_none() {
                            chosen = Some(dist);
                        }
                    }
                }
            }
            if let Some(dist) = chosen {
                message_to_send.sender_key_distribution_message =
                    Some(crate::proto::SenderKeyDistributionMessageProto {
                        group_id: Some(jid.to_string()),
                        axolotl_sender_key_distribution_message: Some(
                            crate::signal::encode_sender_key_distribution_wire(&dist),
                        ),
                    });
            }
        }
        let payload = if is_me {
            crate::proto::Message {
                device_sent_message: Some(crate::proto::DeviceSentMessage {
                    destination_jid: Some(jid.to_string()),
                    message: Some(Box::new(message_to_send.clone())),
                    phash: None,
                }),
                message_context_info: message_to_send.message_context_info.clone(),
                ..Default::default()
            }
        } else {
            message_to_send
        };
        self.assert_sessions(&[participant.to_string()], false)
            .await?;
        let (enc_type, ciphertext) = crate::socket::e2e::encrypt_message_for_device(
            &self.signal_repository,
            creds,
            participant,
            &payload,
        )
        .await?;
        let mut enc = BinaryNode::new("enc")
            .with_attr("v", "2")
            .with_attr("type", enc_type)
            .with_attr("count", count.to_string())
            .with_bytes(ciphertext);
        if let Some(mt) = message_media_type(message) {
            enc = enc.with_attr("mediatype", mt);
        }
        let mut children = vec![enc];
        if should_include_device_identity(true, &[enc_type]) {
            if let Some(node) = build_device_identity_node(creds.account.as_ref()) {
                children.push(node);
            }
        }
        let mut stanza = BinaryNode::new("message")
            .with_attr("id", msg_id)
            .with_attr("type", message_stanza_type(message));
        if is_group {
            stanza = stanza
                .with_attr("to", jid)
                .with_attr("participant", participant);
        } else if is_me {
            stanza = stanza
                .with_attr("to", participant)
                .with_attr("recipient", jid)
                .with_attr("device_fanout", "false");
            stanza = self.with_peer_recipient_attrs(stanza, jid, me_id, me_lid);
        } else {
            stanza = stanza
                .with_attr("to", participant)
                .with_attr("device_fanout", "false");
        }
        Ok(stanza.with_children(children))
    }

    fn lookup_recent_message(&self, remote_jid: &str, id: &str) -> Option<crate::proto::Message> {
        let mut candidates = vec![remote_jid.to_string()];
        let normalized = crate::wa_binary::jid_normalized_user(remote_jid);
        if !normalized.is_empty() && !candidates.contains(&normalized) {
            candidates.push(normalized);
        }
        let alt = if is_lid_family_jid(remote_jid) {
            self.signal_repository
                .lid_mapping
                .get_pn_for_lid(remote_jid)
        } else {
            self.signal_repository
                .lid_mapping
                .get_lid_for_pn(remote_jid)
        };
        if let Some(alt) = alt {
            let normalized_alt = crate::wa_binary::jid_normalized_user(&alt);
            if !candidates.contains(&normalized_alt) {
                candidates.push(normalized_alt);
            }
        }
        for candidate in &candidates {
            if let Some(value) = self.retry_manager.get_recent_message(candidate, id) {
                if let Ok(message) = serde_json::from_value::<crate::proto::Message>(value) {
                    return Some(message);
                }
            }
        }
        let (found_remote, value) = self.retry_manager.find_recent_message_by_id(id)?;
        if crate::wa_binary::is_jid_group(&found_remote)
            != crate::wa_binary::is_jid_group(remote_jid)
        {
            return None;
        }
        serde_json::from_value::<crate::proto::Message>(value).ok()
    }

    async fn send_messages_again(
        &self,
        request: &crate::socket::messages_send::RetryReceiptRequest,
        accepted: Vec<(String, usize)>,
        receipt_node: &BinaryNode,
        inline: bool,
    ) -> Result<Vec<BinaryNode>> {
        let remote_jid = request.remote_jid.as_str();
        let participant = request.participant.as_str();
        let mut messages: Vec<(String, usize, Option<crate::proto::Message>)> = Vec::new();
        for (id, count) in &accepted {
            let mut message = self.lookup_recent_message(remote_jid, id);
            if message.is_none() {
                let callback = self.get_message.lock().expect("lock poisoned").clone();
                if let Some(callback) = callback {
                    message = callback(WAMessageKey {
                        remote_jid: Some(remote_jid.to_string()),
                        remote_jid_alt: None,
                        from_me: Some(true),
                        id: Some(id.clone()),
                        participant: Some(participant.to_string()),
                        participant_alt: None,
                        addressing_mode: None,
                    })
                    .await;
                }
            }
            if message.is_some() {
                self.retry_manager.mark_retry_success(id, remote_jid);
            }
            messages.push((id.clone(), *count, message));
        }
        let has_message = messages.iter().any(|(_, _, m)| m.is_some());
        let creds = self.creds.lock().await.clone();
        let addr = crate::signal::jid_to_signal_protocol_address(participant);
        let mut injected_from_bundle = false;
        let bundle = crate::signal::extract_pre_key_bundle_from_node(receipt_node)
            .ok()
            .flatten()
            .filter(|bundle| {
                get_binary_node_child(receipt_node, "keys").is_some()
                    && bundle.identity_key.len() == 32
                    && bundle.signed_pre_key.len() == 32
                    && !bundle.signed_pre_key_signature.is_empty()
            });
        if let Some(bundle) = bundle {
            let is_offline = receipt_node.attr("offline").is_some();
            let mut allow_inject = true;
            if is_offline {
                let existing_reg = {
                    let store = self.signal_repository.session_store.lock().await;
                    store.get(&addr).map(|s| s.remote_registration_id)
                };
                match existing_reg {
                    None => allow_inject = false,
                    Some(reg) if reg != 0 && reg != bundle.registration_id => {
                        self.signal_repository
                            .session_store
                            .lock()
                            .await
                            .remove(&addr);
                        allow_inject = false;
                    }
                    _ => {}
                }
            }
            if allow_inject {
                if let Ok(session) = crate::signal::DoubleRatchetSession::init_outgoing(
                    &creds.signed_identity_key,
                    &bundle,
                ) {
                    self.signal_repository
                        .session_store
                        .lock()
                        .await
                        .insert(addr.clone(), session);
                    injected_from_bundle = true;
                }
            }
        }
        if !injected_from_bundle {
            if let Some(received_reg) =
                crate::wa_binary::get_binary_node_child_uint(receipt_node, "registration", 4)
            {
                let mut store = self.signal_repository.session_store.lock().await;
                let mismatch = store.get(&addr).is_some_and(|s| {
                    s.remote_registration_id != 0
                        && u64::from(s.remote_registration_id) != received_reg
                });
                if mismatch {
                    store.remove(&addr);
                }
            }
        }
        let current_base_key = {
            let store = self.signal_repository.session_store.lock().await;
            store
                .get(&addr)
                .and_then(|s| s.pending_pre_key.as_ref().map(|p| p.base_key.clone()))
        };
        if let Some(base_key) = current_base_key {
            let base_key_id = format!("{addr}\0{}", request.retry_id);
            if request.count == 2 {
                self.retry_base_keys
                    .lock()
                    .expect("lock poisoned")
                    .insert(base_key_id, base_key);
            } else if request.count > 2 {
                let same = self
                    .retry_base_keys
                    .lock()
                    .expect("lock poisoned")
                    .get(&base_key_id)
                    .is_some_and(|stored| stored == &base_key);
                if same {
                    self.signal_repository
                        .session_store
                        .lock()
                        .await
                        .remove(&addr);
                    self.retry_base_keys
                        .lock()
                        .expect("lock poisoned")
                        .remove(&base_key_id);
                }
            }
        }
        if has_message
            && self.config.enable_auto_session_recreation
            && request.count > 1
            && !injected_from_bundle
        {
            let has_session = {
                let store = self.signal_repository.session_store.lock().await;
                store.get(&addr).is_some()
            };
            if self
                .retry_manager
                .should_recreate_session(&addr, has_session, request.error_code)
            {
                self.signal_repository
                    .session_store
                    .lock()
                    .await
                    .remove(&addr);
            }
        }
        if !injected_from_bundle && has_message {
            self.assert_sessions(&[participant.to_string()], false)
                .await?;
        }
        let mut replies = Vec::new();
        for (id, count, message) in &messages {
            let Some(message) = message else {
                continue;
            };
            match self
                .relay_internal(
                    remote_jid,
                    message,
                    RelayRequest {
                        custom_id: Some(id.clone()),
                        participant: Some((participant.to_string(), *count)),
                        send: !inline,
                    },
                )
                .await
            {
                Ok((_, stanza)) => {
                    if inline {
                        replies.push(stanza);
                    }
                }
                Err(_) => break,
            }
        }
        if crate::wa_binary::is_jid_group(remote_jid) {
            self.forget_sender_key_memory(remote_jid, participant);
        }
        Ok(replies)
    }
}

/// Factory function mirroring `makeWASocket(config)` from `lib/Socket/index.js`.
pub fn make_wa_socket(config: ConnectionConfig, creds: Option<AuthenticationCreds>) -> WASocket {
    WASocket::new(config, creds)
}

type Transport = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

struct Connection {
    tx: mpsc::Sender<Vec<u8>>,
    task: tokio::task::JoinHandle<()>,
}

fn closed() -> BugleysError {
    BugleysError::boom(
        DisconnectReason::ConnectionClosed.code(),
        "Connection closed",
    )
}

fn ws_error(error: tokio_tungstenite::tungstenite::Error) -> BugleysError {
    BugleysError::WebSocket(error.to_string())
}

struct Dispatcher {
    core: SocketCore,
    platform: u8,
}

impl Dispatcher {
    fn update(&self, update: ConnectionUpdate) {
        let _ = self
            .core
            .event_tx
            .send(BaileysEvent::ConnectionUpdate(update));
    }

    fn closed(&self, error: &BugleysError) {
        self.update(ConnectionUpdate {
            connection: Some("close".into()),
            is_online: Some(false),
            status_code: Some(
                error
                    .status_code()
                    .unwrap_or(DisconnectReason::ConnectionClosed.code()),
            ),
            error: Some(error.to_string()),
            ..Default::default()
        });
    }

    async fn qr(&self, reference: &str) {
        let creds = self.core.creds.lock().await;
        let qr = format!(
            "https://wa.me/settings/linked_devices#{reference},{},{},{},{}",
            STANDARD.encode(&creds.noise_key.public),
            STANDARD.encode(&creds.signed_identity_key.public),
            creds.adv_secret_key,
            self.platform
        );
        self.update(ConnectionUpdate {
            qr: Some(qr),
            ..Default::default()
        });
    }

    async fn handle(&self, node: BinaryNode, inline_retry: bool) -> Result<Vec<BinaryNode>> {
        let mut replies = Vec::new();
        match node.tag.as_str() {
            "stream:error" => {
                let info = get_error_code_from_stream_error(&node);
                return Err(BugleysError::boom(info.status_code, info.reason));
            }
            "xmlstreamend" => {
                return Err(BugleysError::boom(
                    DisconnectReason::ConnectionClosed.code(),
                    "Connection Terminated by Server",
                ));
            }
            "failure" => {
                return Err(BugleysError::boom(
                    node.attr("reason")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(500),
                    "Server rejected connection",
                ))
            }
            "success" => {
                self.update(ConnectionUpdate {
                    connection: Some("open".into()),
                    ..Default::default()
                });
            }
            "ib" => {
                if get_binary_node_child(&node, "downgrade_webclient").is_some() {
                    return Err(BugleysError::boom(
                        DisconnectReason::MultideviceMismatch.code(),
                        "Multi-device beta not joined",
                    ));
                }
                if let Some(edge) = get_binary_node_child(&node, "edge_routing") {
                    if let Some(info) =
                        crate::wa_binary::get_binary_node_child_buffer(edge, "routing_info")
                    {
                        self.core.creds.lock().await.routing_info = Some(info.to_vec());
                        let _ = self.core.event_tx.send(BaileysEvent::CredsUpdate);
                    }
                }
                if get_binary_node_child(&node, "offline_preview").is_some() {
                    replies.push(BinaryNode::new("ib").with_children(vec![
                        BinaryNode::new("offline_batch").with_attr(
                            "count",
                            crate::defaults::OFFLINE_BATCH_SIZE.to_string(),
                        ),
                    ]));
                }
                if get_binary_node_child(&node, "offline").is_some() {
                    self.update(ConnectionUpdate {
                        received_pending_notifications: Some(true),
                        ..Default::default()
                    });
                }
            }
            "message" => {
                let creds_snapshot = self.core.creds.lock().await.clone();
                let me_id = creds_snapshot.me.as_ref().map(|m| m.id.as_str());
                replies.push(build_ack_stanza(&node, None, me_id));

                match crate::socket::e2e::decrypt_incoming_message_stanza(
                    &node,
                    &creds_snapshot,
                    &self.core.signal_repository,
                    &self.core.pre_key_manager,
                )
                .await
                {
                    Ok(Some(web_msg)) => {
                        if web_msg.key.from_me != Some(true) {
                            if let (Some(id), Some(from)) = (node.attr("id"), node.attr("from")) {
                                let mut receipt = BinaryNode::new("receipt")
                                    .with_attr("id", id)
                                    .with_attr("to", from);
                                if let Some(participant) = node.attr("participant") {
                                    receipt = receipt.with_attr("participant", participant);
                                }
                                replies.push(receipt);
                            }
                        }
                        if let Ok(mut val) = serde_json::to_value(&web_msg) {
                            if let Some(msg) = web_msg
                                .message
                                .as_ref()
                                .filter(|m| !m.wire_extensions.is_empty())
                            {
                                if let Ok(full) = msg.to_proto_json() {
                                    val["message"] = full;
                                }
                            }
                            if self.core.config.sync_full_history
                                && web_msg.key.from_me == Some(true)
                                && val["message"]["protocolMessage"]["type"] == 5
                                && super::notifications::own_device(
                                    &node,
                                    creds_snapshot.me.as_ref(),
                                )
                            {
                                if let Some(notification) = val
                                    .pointer("/message/protocolMessage/historySyncNotification")
                                    .cloned()
                                {
                                    let events = self.core.event_tx.clone();
                                    let repo = self.core.signal_repository.clone();
                                    tokio::spawn(async move {
                                        let event=match crate::utils::history::process_history_notification(notification).await{
                                            Ok(batch)=>{
                                                repo.lid_mapping.store_lid_pn_mappings(&batch.lid_pn_mappings);
                                                BaileysEvent::MessagingHistorySet(batch)
                                            }
                                            Err(e)=>BaileysEvent::HistorySyncError(e.to_string()),
                                        };
                                        let _ = events.send(event);
                                    });
                                }
                            }
                            let addressing =
                                crate::utils::decode_wa_message::extract_addressing_context(&node);
                            if let (Some(alt), Some(key_obj)) = (
                                addressing.sender_alt,
                                val.get_mut("key").and_then(Value::as_object_mut),
                            ) {
                                let is_group = node
                                    .attr("from")
                                    .is_some_and(crate::wa_binary::is_jid_group);
                                if is_group {
                                    key_obj
                                        .insert("participantAlt".to_string(), Value::String(alt));
                                } else {
                                    key_obj.insert("remoteJidAlt".to_string(), Value::String(alt));
                                }
                            }
                            let _ = self.core.event_tx.send(BaileysEvent::MessagesUpsert {
                                messages: vec![val],
                                event_type: "notify".to_string(),
                            });
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {
                        if let (Some(id), Some(from)) = (node.attr("id"), node.attr("from")) {
                            let retry_participant = node.attr("participant").unwrap_or(from);
                            if let Some(count) = self
                                .core
                                .retry_manager
                                .try_increment_incoming_retry(id, retry_participant)
                            {
                                let ts = node
                                    .attr("t")
                                    .and_then(|s| s.parse::<u64>().ok())
                                    .unwrap_or_else(crate::utils::generics::unix_timestamp_seconds);
                                let mut force_include_keys = false;
                                if count > 1 && self.core.config.enable_auto_session_recreation {
                                    let addr = crate::signal::jid_to_signal_protocol_address(
                                        retry_participant,
                                    );
                                    let has_session = {
                                        let store =
                                            self.core.signal_repository.session_store.lock().await;
                                        store.get(&addr).is_some()
                                    };
                                    if self.core.retry_manager.should_recreate_session(
                                        &addr,
                                        has_session,
                                        None,
                                    ) {
                                        self.core
                                            .signal_repository
                                            .session_store
                                            .lock()
                                            .await
                                            .remove(&addr);
                                        force_include_keys = true;
                                    }
                                }
                                if count > 1 || force_include_keys {
                                    let pre_key = {
                                        let mut pkm = self.core.pre_key_manager.lock().await;
                                        let generated = pkm.generate_pre_keys(1);
                                        generated.into_iter().next()
                                    };
                                    if let Some((pre_key_id, pre_key_pair)) = pre_key {
                                        {
                                            let mut creds = self.core.creds.lock().await;
                                            if pre_key_id >= creds.next_pre_key_id {
                                                creds.next_pre_key_id = pre_key_id + 1;
                                            }
                                        }
                                        let _ = self.core.event_tx.send(BaileysEvent::CredsUpdate);
                                        replies.push(
                                            crate::socket::build_retry_receipt_node_with_keys(
                                                id,
                                                from,
                                                node.attr("participant"),
                                                node.attr("recipient"),
                                                count,
                                                ts,
                                                creds_snapshot.registration_id,
                                                &creds_snapshot.signed_identity_key.public,
                                                (pre_key_id, &pre_key_pair),
                                                &creds_snapshot.signed_pre_key,
                                                creds_snapshot.account.as_ref(),
                                            ),
                                        );
                                    }
                                } else {
                                    replies.push(crate::socket::build_retry_receipt_node(
                                        id,
                                        from,
                                        node.attr("participant"),
                                        count,
                                        ts,
                                        creds_snapshot.registration_id,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            "receipt" => {
                let me = self.core.creds.lock().await.me.clone();
                let me_id = me.as_ref().map(|m| m.id.clone());
                let me_lid = me.as_ref().and_then(|m| m.lid.clone());
                replies.push(build_ack_stanza(&node, None, me_id.as_deref()));

                if let Some(event) = super::notifications::receipts(&node) {
                    let _ = self.core.event_tx.send(event);
                }
                if let Some(request) =
                    parse_retry_receipt(&node, me_id.as_deref(), me_lid.as_deref())
                {
                    if request.from_me {
                        let accepted: Vec<(String, usize)> = request
                            .ids
                            .iter()
                            .filter(|id| {
                                self.core.retry_manager.try_accept_resend(
                                    id,
                                    &request.participant,
                                    request.count,
                                    *id == &request.retry_id,
                                )
                            })
                            .map(|id| {
                                let count = if id == &request.retry_id {
                                    request.count
                                } else {
                                    1
                                };
                                (id.clone(), count)
                            })
                            .collect();
                        if !accepted.is_empty() {
                            if inline_retry {
                                if let Ok(mut resends) = self
                                    .core
                                    .send_messages_again(&request, accepted, &node, true)
                                    .await
                                {
                                    replies.append(&mut resends);
                                }
                            } else {
                                let core = self.core.clone();
                                let receipt_node = node.clone();
                                tokio::spawn(async move {
                                    let _ = core
                                        .send_messages_again(
                                            &request,
                                            accepted,
                                            &receipt_node,
                                            false,
                                        )
                                        .await;
                                });
                            }
                        }
                    }
                }
            }
            "notification" => {
                let me_id = self
                    .core
                    .creds
                    .lock()
                    .await
                    .me
                    .as_ref()
                    .map(|m| m.id.clone());
                replies.push(build_ack_stanza(&node, None, me_id.as_deref()));

                for event in super::notifications::events(
                    &node,
                    &self.core.signal_repository,
                    &self.core.device_cache,
                ) {
                    let _ = self.core.event_tx.send(event);
                }
                if node.attr("type") == Some("link_code_companion_reg") {
                    let creds_snapshot = self.core.creds.lock().await.clone();
                    let tag = format!("{}cf", generate_md_tag_prefix());
                    if let Some(finish) =
                        crate::utils::pairing_code::process_primary_hello_notification(
                            &node,
                            &tag,
                            &creds_snapshot,
                        )?
                    {
                        {
                            let mut creds = self.core.creds.lock().await;
                            creds.adv_secret_key = finish.adv_secret_key;
                            creds.registered = true;
                        }
                        let _ = self.core.event_tx.send(BaileysEvent::CredsUpdate);
                        replies.push(finish.iq);
                    }
                }
            }
            "presence" | "chatstate" => {
                if let Some(event) = super::chats::parse_presence(&node) {
                    let _ = self.core.event_tx.send(event);
                }
            }
            "call" => {
                if let Some(call) = parse_call_event(&node) {
                    let _ = self.core.event_tx.send(BaileysEvent::Call(vec![call]));
                }
            }
            "iq" => {
                if let Some(pair) = get_binary_node_child(&node, "pair-device") {
                    let reference = crate::wa_binary::get_binary_node_child_string(pair, "ref")
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| BugleysError::boom(400, "Missing pairing reference"))?;
                    self.qr(&reference).await;
                    if let Some(id) = node.attr("id") {
                        replies.push(
                            BinaryNode::new("iq")
                                .with_attr("id", id)
                                .with_attr("to", S_WHATSAPP_NET)
                                .with_attr("type", "result"),
                        );
                    }
                    return Ok(replies);
                }
                if get_binary_node_child(&node, "pair-success").is_some() {
                    let mut creds = self.core.creds.lock().await;
                    let paired = configure_successful_pairing(
                        &node,
                        &creds.adv_secret_key,
                        &creds.signed_identity_key,
                    )?;
                    if let (Some(lid), Some(key)) =
                        (&paired.lid, &paired.account.account_signature_key)
                    {
                        creds.signal_identities.push(serde_json::json!({
                            "identifier": {"name":lid,"deviceId":0},
                            "identifierKey":crate::utils::crypto::generate_signal_pub_key(key)
                        }));
                    }
                    creds.account = Some(paired.account);
                    creds.platform = paired.platform;
                    creds.registered = true;
                    creds.me = Some(Contact {
                        id: paired.jid,
                        lid: paired.lid,
                        phone_number: None,
                        name: paired.biz_name,
                        notify: None,
                        verified_name: None,
                        img_url: None,
                        status: None,
                    });
                    drop(creds);
                    let _ = self.core.event_tx.send(BaileysEvent::CredsUpdate);
                    self.update(ConnectionUpdate {
                        is_new_login: Some(true),
                        ..Default::default()
                    });
                    replies.push(paired.reply);
                    return Ok(replies);
                }
            }
            _ => {}
        }
        if matches!(node.tag.as_str(), "iq" | "ack") {
            if let Some(id) = node.attr("id") {
                if let Some(waiter) = self.core.pending_queries.lock().await.remove(id) {
                    let _ = waiter.send(node);
                }
            }
        }
        Ok(replies)
    }

    async fn run(
        &self,
        mut ws: Transport,
        noise: Arc<Mutex<NoiseHandler>>,
        mut rx: mpsc::Receiver<Vec<u8>>,
        interval: Duration,
    ) -> Result<()> {
        let mut next_ping = Instant::now() + interval;
        let mut pong_deadline = None;
        let mut ping_id = None;
        let mut refs = std::collections::VecDeque::new();
        let mut current_ref = None;
        let mut rotate = None;
        enum Action {
            Outbound(Option<Vec<u8>>),
            Incoming(Option<tokio_tungstenite::tungstenite::Result<WsMessage>>),
            Rotate,
            Ping,
        }
        loop {
            let action = tokio::select! {
                data = rx.recv() => Action::Outbound(data),
                msg = ws.next() => Action::Incoming(msg),
                _ = tokio::time::sleep_until(rotate.unwrap_or(next_ping)), if rotate.is_some() => Action::Rotate,
                _ = tokio::time::sleep_until(pong_deadline.unwrap_or(next_ping)), if !interval.is_zero() => Action::Ping,
            };
            let data = match action {
                Action::Outbound(data) => data.ok_or_else(closed)?,
                Action::Rotate => {
                    let reference: String = refs
                        .pop_front()
                        .ok_or_else(|| BugleysError::Timeout("Pairing QR expired".into()))?;
                    self.qr(&reference).await;
                    current_ref = Some(reference);
                    rotate = Some(Instant::now() + Duration::from_secs(20));
                    continue;
                }
                Action::Ping => {
                    if pong_deadline.is_some() {
                        return Err(BugleysError::Timeout("Keepalive".into()));
                    }
                    let id = generate_md_tag_prefix();
                    let ping = BinaryNode::new("iq")
                        .with_attr("id", id.clone())
                        .with_attr("to", S_WHATSAPP_NET)
                        .with_attr("type", "get")
                        .with_attr("xmlns", "w:p")
                        .with_children(vec![BinaryNode::new("ping")]);
                    ping_id = Some(id);
                    next_ping = Instant::now() + interval;
                    pong_deadline = Some(next_ping + Duration::from_secs(5));
                    encode_binary_node(&ping)?
                }
                Action::Incoming(msg) => {
                    let bytes = match msg.ok_or_else(closed)?.map_err(ws_error)? {
                        WsMessage::Binary(bytes) => bytes,
                        WsMessage::Close(_) => return Ok(()),
                        _ => continue,
                    };
                    let frames = noise.lock().await.decode_frame(&bytes)?;
                    for frame in frames {
                        let NoiseFrame::Node(node) = frame else {
                            return Err(BugleysError::boom(400, "Unexpected raw frame"));
                        };
                        if node.tag == "iq"
                            && ping_id.is_some()
                            && node.attr("id") == ping_id.as_deref()
                        {
                            pong_deadline = None;
                            ping_id = None;
                            continue;
                        }
                        if node.tag == "iq" {
                            if let Some(pair) = get_binary_node_child(&node, "pair-device") {
                                current_ref =
                                    crate::wa_binary::get_binary_node_child_string(pair, "ref");
                                refs = get_binary_node_children(pair, "ref")
                                    .into_iter()
                                    .skip(1)
                                    .filter_map(|r| match &r.content {
                                        Some(BinaryNodeContent::Bytes(b)) => {
                                            String::from_utf8(b.clone()).ok()
                                        }
                                        Some(BinaryNodeContent::String(s)) => Some(s.clone()),
                                        _ => None,
                                    })
                                    .collect();
                                rotate = Some(Instant::now() + Duration::from_secs(60));
                            }
                        }
                        if node.tag == "success"
                            || get_binary_node_child(&node, "pair-success").is_some()
                        {
                            rotate = None;
                            refs.clear();
                            current_ref = None;
                        }
                        if node.tag == "notification"
                            && node.attr("type") == Some("companion_reg_refresh")
                            && ["companion_reg_refresh", "pair-device-rotate-qr"]
                                .iter()
                                .any(|tag| get_binary_node_child(&node, tag).is_some())
                        {
                            let mut creds = self.core.creds.lock().await;
                            if creds.me.is_none() {
                                creds.adv_secret_key =
                                    STANDARD.encode(crate::utils::crypto::random_bytes(32));
                                drop(creds);
                                let _ = self.core.event_tx.send(BaileysEvent::CredsUpdate);
                                if let Some(reference) = &current_ref {
                                    self.qr(reference).await;
                                }
                            }
                        }
                        for reply in self.handle(node, false).await? {
                            let frame = noise
                                .lock()
                                .await
                                .encode_frame(&encode_binary_node(&reply)?)?;
                            ws.send(WsMessage::Binary(frame)).await.map_err(ws_error)?;
                        }
                    }
                    continue;
                }
            };
            let frame = noise.lock().await.encode_frame(&data)?;
            ws.send(WsMessage::Binary(frame)).await.map_err(ws_error)?;
        }
    }
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod transport_tests;

#[cfg(test)]
#[path = "relay_tests.rs"]
mod relay_tests;
