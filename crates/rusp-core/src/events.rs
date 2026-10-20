use std::fmt;

use serde::Serialize;

/// How the two sides ended up connected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "addr", rename_all = "snake_case")]
pub enum Via {
    Relay(String),
    Lan(String),
}

impl fmt::Display for Via {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Via::Relay(a) => write!(f, "relay {a}"),
            Via::Lan(a) => write!(f, "local network ({a})"),
        }
    }
}

/// Progress notifications for frontends. Progress events are throttled.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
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
