//! Core of rusp: an end-to-end encrypted file transfer tool in the spirit of croc.
//!
//! The pieces:
//! - [`code`]: six-digit codes (`482 913`) or word codes (`1234-word-word-word`), and the room id derived from them.
//! - [`crypto`]: SPAKE2 key exchange and the ChaCha20-Poly1305 framed channel built on it.
//! - [`session`]: links (authenticated channels read by their own task) and the
//!   two directions of a transfer over them.
//! - [`relay`]: the relay server and its client handshake. The relay only pipes ciphertext.
//! - [`lan`]: direct connections on the local network, found with a UDP broadcast.
//! - [`transfer`]: the send/receive state machines that frontends (CLI, TUI, app) drive.
//! - [`direct`]: moving a running transfer onto a direct Wi-Fi link between the devices.
//! - [`route`]: the route indicator frontends show while a transfer runs.
//! - [`identity`]: this device's long-term key and name, and the devices it remembers.
//! - [`nearby`]: finding devices on the local network that have Rusp open, and
//!   sending to them without a code.

pub mod code;
pub mod config;
pub mod crypto;
pub mod direct;
pub mod error;
pub mod events;
pub mod identity;
pub mod lan;
pub mod nearby;
pub mod protocol;
pub mod qr;
pub mod relay;
pub mod route;
pub mod session;
pub mod transfer;
pub mod transport;
mod util;

pub use code::{Code, CodeStyle};
pub use config::{Overrides, Settings};
pub use error::{Error, Result};
pub use events::{Event, EventSink, PeerView, Reply, Trust, Via};
pub use nearby::{NearbyMode, NearbyService};
pub use protocol::{FileMeta, Offer, Platform};
pub use route::{Route, RouteKind};
pub use session::Link;
pub use transfer::{
    Cancel, Decision, Incoming, ReceiveOptions, ReceiveSummary, SendItem, SendRequest, Source,
    receive, receive_invited, receive_session, send, send_session, send_with_new_code,
};
pub use transport::Options;
pub use util::{format_bytes, sanitize_rel_path};

/// Default TCP port of a relay and UDP port of LAN discovery.
pub const DEFAULT_PORT: u16 = 9009;

/// A relay address baked in at compile time with `RUSP_DEFAULT_RELAY=host:port cargo build`.
/// Without it (or with it empty), rusp works on the local network only until a
/// relay is configured.
pub const BUILTIN_RELAY: Option<&str> = match option_env!("RUSP_DEFAULT_RELAY") {
    Some(relay) if !relay.is_empty() => Some(relay),
    _ => None,
};
