//! Faithful Rust port of `bugleys` (Baileys 7.3.0) — the WhatsApp Web API library.
//!
//! Organized to mirror the original TypeScript/JavaScript modules:
//! - [`defaults`]: Protocol constants, media maps, and connection configuration defaults
//! - [`types`]: Core types, enums (`DisconnectReason`, `SyncState`), and event payloads
//! - [`wa_binary`]: WhatsApp binary XML encoder/decoder, JID utilities, and node helpers
//! - [`wam`]: WhatsApp Metrics binary encoder and full embedded event/global definitions
//! - [`wa_usync`]: USync query builder and all 7 protocol parsers
//! - [`signal`]: LID/PN mapping store and Signal Group SenderKey cipher/record store
//! - [`utils`]: Noise XX handler, AES/Curve/HKDF/PBKDF2 crypto, LT Hash, proto wire,
//!   message secret crypto, media encryption, auth persistence, retry manager, and helpers
//! - [`socket`]: Async `WASocket` client, MEX GraphQL, groups, chats, communities, business, reports

pub mod defaults;
pub mod error;
pub mod proto;
pub mod signal;
pub mod socket;
pub mod types;
pub mod utils;
pub mod wa_binary;
pub mod wa_usync;
pub mod wam;

pub use defaults::*;
pub use error::{BugleysError, Result};
pub use socket::{make_wa_socket, GetMessageCallback, GetMessageFuture, WASocket};
pub use types::*;
