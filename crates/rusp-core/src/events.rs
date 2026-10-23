use std::fmt;

use serde::Serialize;

use crate::protocol::Platform;

/// How the two sides ended up connected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "addr", rename_all = "snake_case")]
pub enum Via {
    Relay(String),
    Lan(String),
    /// A direct Wi-Fi link, described like "Wi-Fi Direct · 5 GHz".
    Direct(String),
}

impl fmt::Display for Via {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Via::Relay(a) => write!(f, "relay {a}"),
            Via::Lan(a) => write!(f, "local network ({a})"),
            Via::Direct(d) => write!(f, "direct link ({d})"),
        }
    }
}

/// How far to trust the device on the other end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// Its key matches a device the user remembered.
    Remembered,
    /// A device never remembered.
    New,
    /// Uses the name of a remembered device, but with a different key.
    Mismatch,
}

/// The device on the other end, when the link authenticated a device rather
/// than a code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerView {
    pub name: String,
    pub platform: Platform,
    pub trust: Trust,
    /// The check number both screens show, until the two devices remember
    /// each other.
    pub check: Option<String>,
    /// It remembers this device, by its own account. Until it does, the
    /// number shows even for a device remembered here.
    pub knows_you: bool,
    /// What a remembered device calls itself now, when that isn't the name
    /// it was remembered under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls_itself: Option<String>,
}

/// Steps of moving a transfer onto a direct Wi-Fi link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectStage {
    Planning,
    Permission,
    Hosting,
    Joining,
    Connecting,
    Switched,
    SwitchedBack,
    Failed,
}

/// Progress notifications for frontends. Progress events are throttled.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    /// Sender: the code to show. `changed` when it replaces one already shown.
    Code {
        code: String,
        display: String,
        changed: bool,
    },
    /// Sender is waiting for the receiver.
    Waiting {
        relay: Option<String>,
        lan_port: Option<u16>,
    },
    /// Receiver is looking for the sender.
    Searching,
    /// Something non-fatal went wrong (e.g. relay unreachable but LAN still works).
    Warning {
        message: String,
    },
    Connected {
        via: Via,
    },
    /// Who is on the other end, for links that authenticate a device.
    Peer(PeerView),
    /// The other side cancelled or went away while the receiver was deciding.
    Cancelled,
    Started {
        files: usize,
        total: u64,
    },
    FileStarted {
        index: usize,
        path: String,
        size: u64,
        offset: u64,
    },
    Progress {
        index: usize,
        file_done: u64,
        file_size: u64,
        done: u64,
        total: u64,
    },
    FileDone {
        index: usize,
        path: String,
    },
    /// Setting up a direct link; `detail` says what happened, for people.
    Direct {
        stage: DirectStage,
        detail: String,
    },
    /// The running transfer moved to another link.
    LinkChanged {
        via: Via,
    },
    Finished,
}

pub trait EventSink: Send + Sync {
    fn emit(&self, event: Event);
}

impl<F: Fn(Event) + Send + Sync> EventSink for F {
    fn emit(&self, event: Event) {
        self(event)
    }
}

/// An [`EventSink`] that drops everything.
pub struct NoEvents;

impl EventSink for NoEvents {
    fn emit(&self, _: Event) {}
}
