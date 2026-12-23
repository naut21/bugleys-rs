use super::*;
use crate::types::KeyPair;
use crate::utils::proto_wire::varint_field;
use tokio::net::TcpListener;

fn cert(key: &KeyPair, issuer: &KeyPair, serial: u64) -> Vec<u8> {
    let details = [
        varint_field(1, serial),
        varint_field(2, serial - 1),
        bytes_field(3, &key.public),
    ]
    .concat();
    let signature = Curve::sign(&issuer.private, &details).unwrap();
    [bytes_field(1, &details), bytes_field(2, &signature)].concat()
}

fn field(data: &[u8], number: u32) -> &[u8] {
    read_fields(data)
        .unwrap()
        .into_iter()
        .find_map(|f| match f.value {
            WireValue::Bytes(value) if f.field == number => Some(value),
            _ => None,
        })
        .unwrap()
}

async fn serve(listener: TcpListener, root: KeyPair) {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    let hello = ws.next().await.unwrap().unwrap().into_data();
    assert_eq!(hello[..4], NOISE_WA_HEADER);
    let client = field(field(&hello[7..], 2), 1);
    assert_eq!(client.len(), 32);
    let ephemeral = Curve::generate_key_pair();
    let server = Curve::generate_key_pair();
    let intermediate = Curve::generate_key_pair();
    let chain = [
        bytes_field(1, &cert(&server, &intermediate, 2)),
        bytes_field(2, &cert(&intermediate, &root, 1)),
    ]
    .concat();
    let mut noise = NoiseHandler::new(
        KeyPair {
            private: vec![],
            public: client.to_vec(),
        },
        &NOISE_WA_HEADER,
        None,
    );
    noise.authenticate(&ephemeral.public);
    noise
        .mix_into_key(&Curve::shared_key(&ephemeral.private, client).unwrap())
        .unwrap();
    let encrypted = noise.encrypt(&server.public).unwrap();
    noise
        .mix_into_key(&Curve::shared_key(&server.private, client).unwrap())
        .unwrap();
    let payload = noise.encrypt(&chain).unwrap();
    let response = bytes_field(
        3,
        &[
            bytes_field(1, &ephemeral.public),
            bytes_field(2, &encrypted),
            bytes_field(3, &payload),
        ]
        .concat(),
    );
    let framed = noise.encode_frame(&response).unwrap();
    for chunk in [&framed[4..6], &framed[6..]] {
        ws.send(WsMessage::Binary(chunk.to_vec())).await.unwrap();
    }
    let finish = ws.next().await.unwrap().unwrap().into_data();
    let finish = field(&finish[3..], 4);
    let static_key = noise.decrypt(field(finish, 1)).unwrap();
    noise
        .mix_into_key(&Curve::shared_key(&ephemeral.private, &static_key).unwrap())
        .unwrap();
    let registration = noise.decrypt(field(finish, 2)).unwrap();
    assert_eq!(field(field(&registration, 19), 3).len(), 32);
    noise.finish_init_responder().unwrap();
    let pair = BinaryNode::new("iq")
        .with_attr("id", "pair")
        .with_children(vec![BinaryNode::new("pair-device")
            .with_children(vec![BinaryNode::new("ref").with_text("test-ref")])]);
    for node in [pair, BinaryNode::new("success")] {
        let frame = noise
            .encode_frame(&encode_binary_node(&node).unwrap())
            .unwrap();
        ws.send(WsMessage::Binary(frame)).await.unwrap();
    }
    for id in ["pair", "query", "ack-test", "pending"] {
        let data = ws.next().await.unwrap().unwrap().into_data();
        let frames = noise.decode_frame(&data).unwrap();
        let [NoiseFrame::Node(node)] = frames.as_slice() else {
            panic!("expected node")
        };
        assert_eq!(node.attr("id"), Some(id));
        if id == "pair" {
            assert_eq!(node.attr("type"), Some("result"))
        }
        if id == "query" || id == "ack-test" {
            let reply = BinaryNode::new(if id == "query" { "iq" } else { "ack" })
                .with_attr("id", id)
                .with_attr("type", "result");
            let data = noise
                .encode_frame(&encode_binary_node(&reply).unwrap())
                .unwrap();
            ws.send(WsMessage::Binary(data)).await.unwrap();
        }
    }
    ws.close(None).await.unwrap();
}

async fn setup() -> (TcpListener, WASocket) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = ConnectionConfig {
        wa_web_socket_url: format!("ws://{}", listener.local_addr().unwrap()),
        connect_timeout_ms: 3000,
        ..Default::default()
    };
    (listener, WASocket::new(config, None))
}

#[tokio::test]
async fn encrypted_socket_roundtrip() {
    timeout(Duration::from_secs(6), async {
        let (listener, socket) = setup().await;
        let mut events = socket.subscribe();
        let root = Curve::generate_key_pair();
        let public = root.public.clone();
        let server = tokio::spawn(serve(listener, root));
        socket
            .connect_with_root(CertificateRoot {
                public_key: &public,
                serial: 0,
            })
            .await
            .unwrap();
        assert_eq!(socket.connect().await.unwrap_err().status_code(), Some(409));
        for expected in ["connecting", "qr", "open"] {
            let BaileysEvent::ConnectionUpdate(update) = events.recv().await.unwrap() else {
                panic!("expected connection update")
            };
            if expected == "qr" {
                assert!(update.qr.unwrap().contains("#test-ref,"))
            } else {
                assert_eq!(update.connection.as_deref(), Some(expected))
            }
        }
        let reply = socket
            .query(BinaryNode::new("iq").with_attr("id", "query"), None)
            .await
            .unwrap();
        assert_eq!(reply.attr("type"), Some("result"));
        let ack = socket
            .query(BinaryNode::new("message").with_attr("id", "ack-test"), None)
            .await
            .unwrap();
        assert_eq!(ack.tag, "ack");
        let error = socket
            .query(BinaryNode::new("iq").with_attr("id", "pending"), None)
            .await
            .unwrap_err();
        assert_eq!(error.status_code(), Some(428));
        assert!(socket.pending_queries.lock().await.is_empty());
        assert!(socket.send_raw_message(b"closed").await.is_err());
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn malformed_hello_fails_before_transport_opens() {
    let (listener, socket) = setup().await;
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        ws.next().await.unwrap().unwrap();
        ws.send(WsMessage::Binary(vec![0, 0, 1, 0])).await.unwrap();
    });
    assert_eq!(socket.connect().await.unwrap_err().status_code(), Some(400));
    assert!(socket.connection.lock().await.is_none());
    server.await.unwrap();
}
