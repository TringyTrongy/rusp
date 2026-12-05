use std::fmt;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tokio::sync::oneshot;

use crate::protocol::Platform;

/// How the two sides ended up connected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "addr", rename_all = "snake_case")]
pub enum Via {
    Relay(String),
    Lan(String),
    /// A direct Wi-Fi link: its band, like "5 GHz", and the other device's
    /// address on it.
    Direct {
        band: String,
        addr: String,
    },
}

impl fmt::Display for Via {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Via::Relay(a) => write!(f, "relay {a}"),
            Via::Lan(a) => write!(f, "local network ({a})"),
            Via::Direct { band, addr } => write!(f, "direct link ({band}, {addr})"),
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
    /// Waiting for a person: this device's user, about leaving its Wi-Fi
    /// network, or the other device's.
    Asking,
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
    /// Sender: a direct Wi-Fi network is up for devices that share no
    /// network with this one. Until the transfer starts, show
    /// [`qr_text`](crate::direct::qr_text) of the code and this, in place of
    /// the code alone; it stays valid when the code changes.
    Invite {
        invite: crate::direct::Secret,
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
        /// With `Failed` and `SwitchedBack`: why, in a few words.
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// A faster direct link needs this device to leave its Wi-Fi network for
    /// about `minutes`. Ask the user, and answer with `reply`; no answer
    /// within `wait_secs` counts as no. Asked at most once per transfer, and
    /// over once another `Direct` event arrives.
    DirectConsent {
        /// The other device, as the question names it.
        peer_name: String,
        minutes: u32,
        wait_secs: u32,
        #[serde(skip)]
        reply: Reply,
    },
    /// The running transfer moved to another link.
    LinkChanged {
        via: Via,
    },
    Finished,
}

/// The answer to a question a transfer asks its user. Clones share it and
/// the first answer counts; once every clone is dropped unanswered, the
/// answer is no.
#[derive(Clone)]
pub struct Reply(Arc<Mutex<Option<oneshot::Sender<bool>>>>);

impl Reply {
    /// A question to ask, and where its answer arrives.
    pub fn pair() -> (Reply, oneshot::Receiver<bool>) {
        let (tx, rx) = oneshot::channel();
        (Reply(Arc::new(Mutex::new(Some(tx)))), rx)
    }

    pub fn answer(&self, yes: bool) {
        if let Some(tx) = self.0.lock().unwrap().take() {
            let _ = tx.send(yes);
        }
    }

    /// Whether the transfer still waits for the answer.
    pub fn is_open(&self) -> bool {
        self.0
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|tx| !tx.is_closed())
    }
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Reply")
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_counts_once_and_dropping_it_is_no() {
        let (reply, mut answer) = Reply::pair();
        let shown = reply.clone();
        assert!(shown.is_open());
        shown.answer(true);
        reply.answer(false);
        assert_eq!(answer.try_recv(), Ok(true));
        assert!(!reply.is_open());

        let (reply, mut answer) = Reply::pair();
        drop(reply);
        assert!(answer.try_recv().is_err());

        let (reply, answer) = Reply::pair();
        drop(answer);
        assert!(!reply.is_open());
    }
}
