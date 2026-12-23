<img src="./assets/readme-banner.svg" width="100%" alt="Bugleys.rs — A WhatsApp Web library for Rust">

# Bugleys RS

[![Rust](https://img.shields.io/badge/Rust-2021-24292f?logo=rust)](./Cargo.toml)
[![Runtime](https://img.shields.io/badge/Runtime-Tokio-147d6b)](https://tokio.rs/)
[![License](https://img.shields.io/badge/License-MIT-326b9b)](./Cargo.toml)
[![Status](https://img.shields.io/badge/Status-In_development-b76b26)](#compatibility)

Bugleys RS connects a Rust application to WhatsApp Web over WebSockets. Link a device, subscribe to incoming messages, and send text or media through an async Tokio socket. The library runs without a browser or Node.js.

[Install](#installation) · [Connect](#link-a-device) · [Send messages](#send-messages) · [Events](#events) · [Source guide](#source-guide) · [Contribute](#development)

> [!IMPORTANT]
> This independent port follows [Bugleys](https://github.com/naut21/bugleys), a fork of [Baileys](https://github.com/WhiskeySockets/Baileys). The crate version tracks the JavaScript reference. See [compatibility](#compatibility) before deploying.

## Installation

Add the library and its async runtime to your application's `Cargo.toml`. The repository is named `bugleys-rs` and the crate is imported as `bugleys`.

```toml
[dependencies]
bugleys = { git = "https://github.com/naut21/bugleys-rs.git", branch = "main" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Commit your application's `Cargo.lock` to keep builds on the same revision.

## Link a device

The [connection example](./examples/connect.rs) handles pairing, saves credentials and Signal state in `./auth_info/`, and reconnects when WhatsApp requests a restart.

```sh
git clone https://github.com/naut21/bugleys-rs.git
cd bugleys-rs
cargo run --locked --example connect -- --code 15551234567
```

Replace the example number with your country code and phone number, digits only. In WhatsApp, open **Linked devices → Link a device → Link with phone number** and enter the displayed code.

<details>
<summary>Use a QR code instead</summary>

```sh
cargo run --locked --example connect
```

The example prints the raw QR payload. Render it locally with a QR encoder and scan it from **Linked devices**. Run from the same directory on subsequent starts to reuse the saved session.

</details>

> [!WARNING]
> Keep pairing codes, QR payloads, logs and the entire `auth_info/` directory private. The demo prints incoming messages to the terminal.

## Send messages

Once the socket reports `open`, pass it to a helper like this one. A personal chat uses a JID such as `15551234567@s.whatsapp.net`. For replies, use the incoming message's `key.remoteJid` so group and LID addresses stay intact.

```rust
use bugleys::{socket::media::Media, Result, WASocket};

async fn send_photo(socket: &WASocket, jid: &str, jpeg: &[u8]) -> Result<()> {
    socket.send_text(jid, "Here's the photo.").await?;
    let image = Media::Image {
        mimetype: "image/jpeg",
        caption: Some("Sunset"),
    };
    socket.send_media(jid, jpeg, image).await?;
    Ok(())
}
```

### Stickers with sound

```rust
use bugleys::{Result, WASocket};

async fn send_sticker(socket: &WASocket, jid: &str, webp: &[u8], opus: &[u8]) -> Result<()> {
    socket.send_sticker(jid, webp, Some(opus)).await?;
    Ok(())
}
```

Supply a prepared WebP. Pass `None` for a silent sticker. Sound accepts Ogg Opus or MP4/M4A audio up to 30 seconds and 1,000,000 bytes. Channels, statuses and bot chats cannot carry sticker audio.

## Events

Subscribe **before** calling `connect()` to receive the first pairing and connection updates. The [example event loop](./examples/connect.rs) shows how to restore the previous session and persist changes.

| [Event](./src/types/mod.rs) | What to do |
| --- | --- |
| `ConnectionUpdate` | Handle pairing, connection state and disconnect reasons. |
| `CredsUpdate` | Persist the latest credentials and Signal state. |
| `MessagesUpsert` | Iterate over every message in the batch. |
| `MessageReceiptUpdate` | Match delivery and read receipts by message ID. |
| `MessagingHistorySet` | Merge history batches using their chunk order. |
| `HistorySyncError` | Inspect the failed history import. |
| `GroupParticipantsUpdate` | Refresh the membership of the affected group. |

## Source guide

| Module | What lives here |
| --- | --- |
| [Socket](./src/socket/socket.rs) | WebSocket lifecycle, pairing, relay and retries |
| [Messages and media](./src/socket/media.rs) | Uploads, images, video, audio, documents and stickers |
| [Groups](./src/socket/groups.rs) · [Communities](./src/socket/communities.rs) | Metadata, invitations, membership and linked groups |
| [Profiles](./src/socket/profile.rs) · [Newsletters](./src/socket/newsletter.rs) | Profile updates, business details and channel operations |
| [Protobuf](./src/proto) · [Binary nodes](./src/wa_binary) | Message encoding, wire descriptors, JIDs and stanzas |
| [Signal](./src/signal) · [Utilities](./src/utils) | Sessions, sender keys, authentication storage and history |
| [USync](./src/wa_usync) · [WAM](./src/wam) | Contact and device queries, metrics encoding |

<details>
<summary>Working with the protobuf schema</summary>

Use `Message::from_proto_json` and `Message::to_proto_json` for fields outside the convenience structs. Use camelCase names, base64 bytes, numeric enum values and decimal strings for 64-bit integers. Edit the full JSON when changing nested fields to preserve data outside the typed subset.

The [schema generator](./scripts/schema.py) reads the compiled JavaScript from `protococktail@3.1058448691.0`. Regeneration requires Python with the protobuf package. The [upstream license](./assets/protococktail.LICENSE) accompanies the embedded descriptor.

</details>

## Compatibility

The [schema tests](./tests/schema.rs) compare 3,205 single-field encodings across 642 message types with a reference digest from JavaScript. The [simulated socket tests](./src/socket/relay_tests.rs) exercise encrypted delivery, retries and media routing.

Live pairing, reconnects, history downloads, uploads and delivery still need end-to-end verification. App-state synchronization, chat mutations, GraphQL catalog operations, scheduled messages, polls and events have partial coverage. History inflation is limited to 128 MiB per chunk.

## Development

```sh
cargo test --locked --all-targets
cargo doc --locked --no-deps --open
```

When [reporting a bug](https://github.com/naut21/bugleys-rs/issues), include your Rust version, operating system and a minimal reproduction. Remove phone numbers, credentials and message contents.

## Attribution and license

Based on [Bugleys](https://github.com/naut21/bugleys) and [WhiskeySockets/Baileys](https://github.com/WhiskeySockets/Baileys). Licensed under MIT as declared in [Cargo.toml](./Cargo.toml).

This project is independent of WhatsApp and Meta. Use it only with accounts you control and respect the privacy and consent of the people you contact.
