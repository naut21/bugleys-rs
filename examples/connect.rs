//! Interactive WhatsApp Web connection example supporting both QR and Pairing Code.
//!
//! Usage:
//!   # QR code login (persists credentials in ./auth_info):
//!   cargo run --example connect
//!
//!   # Pairing code login (8-char code, default "BUGLEYSS"):
//!   cargo run --example connect -- --code 50412345678
//!   cargo run --example connect -- --code 50412345678 MYCODE12

use bugleys::defaults::ConnectionConfig;
use bugleys::socket::make_wa_socket;
use bugleys::types::{BaileysEvent, DisconnectReason};
use bugleys::utils::reconnect::{default_reconnect_policy, ReconnectContext, ReconnectInitiator};
use bugleys::utils::use_multi_file_auth_state::MultiFileAuthState;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (phone, custom_code) = if args.first().map(String::as_str) == Some("--code") {
        let phone = args
            .get(1)
            .cloned()
            .expect("Usage: connect --code <phone_digits> [8_char_code]");
        let code = args.get(2).cloned();
        (Some(phone), code)
    } else {
        (None, None)
    };

    let auth = MultiFileAuthState::open("./auth_info").await?;
    let mut attempt: u32 = 0;

    loop {
        let creds = auth.creds.lock().await.clone();
        let is_registered = creds.registered;
        let sock = make_wa_socket(ConnectionConfig::default(), Some(creds));
        if let Some(snapshot) = auth.load_signal_state().await? {
            sock.import_signal_state(snapshot).await;
        }
        let mut rx = sock.subscribe();

        println!("Connecting to {}...", sock.config.wa_web_socket_url);
        sock.connect().await?;

        let mut requested_code = false;
        let mut should_reconnect: Option<u64> = None;

        while let Ok(ev) = rx.recv().await {
            match ev {
                BaileysEvent::CredsUpdate => {
                    let latest = sock.creds.lock().await.clone();
                    *auth.creds.lock().await = latest;
                    auth.save_creds().await?;
                    auth.save_signal_state(&sock.export_signal_state().await)
                        .await?;
                }
                BaileysEvent::MessagesUpsert { messages, event_type } => {
                    auth.save_signal_state(&sock.export_signal_state().await)
                        .await?;
                    println!("MessagesUpsert ({event_type}): {messages:?}");
                }
                BaileysEvent::ConnectionUpdate(update) => {
                    if let Some(qr) = &update.qr {
                        if let Some(ref phone_num) = phone {
                            if !is_registered && !requested_code {
                                requested_code = true;
                                match sock
                                    .request_pairing_code(phone_num, custom_code.as_deref())
                                    .await
                                {
                                    Ok(code) => {
                                        println!("\n=== PAIRING CODE ===");
                                        println!("Enter this code in WhatsApp -> Linked Devices -> Link with phone number: {code}");
                                        println!("====================\n");
                                    }
                                    Err(err) => {
                                        eprintln!("Failed to request pairing code: {err}");
                                    }
                                }
                            }
                        } else {
                            println!("\n=== SCAN THIS QR IN WHATSAPP ===");
                            println!("{qr}");
                            println!("================================\n");
                        }
                    }
                    if update.connection.as_deref() == Some("open") {
                        attempt = 0;
                        let me = sock.creds.lock().await.me.clone();
                        println!("Connected as: {me:?}");
                        if let Err(err) = sock.send_passive_iq("active").await {
                            eprintln!("send_passive_iq(active) warning: {err}");
                        }
                    }
                    if update.received_pending_notifications == Some(true) {
                        println!("Initial offline notifications synced.");
                    }
                    if update.connection.as_deref() == Some("close") {
                        let status = update.status_code;
                        println!(
                            "Connection closed (status={status:?}, error={:?})",
                            update.error
                        );
                        let is_logged_in = sock.creds.lock().await.me.is_some();
                        if status == Some(DisconnectReason::RestartRequired.code()) {
                            attempt = 0;
                            should_reconnect = Some(0);
                        } else {
                            attempt += 1;
                            should_reconnect = default_reconnect_policy(ReconnectContext {
                                status_code: status,
                                initiated_by: ReconnectInitiator::Remote,
                                attempt,
                                is_logged_in,
                            });
                        }
                        break;
                    }
                }
                other => {
                    println!("Event: {other:?}");
                }
            }
        }

        match should_reconnect {
            Some(delay_ms) => {
                println!("Reconnecting in {delay_ms}ms...");
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
            None => {
                println!("Stopping (non-recoverable disconnect or unpaired timeout).");
                break;
            }
        }
    }

    Ok(())
}
