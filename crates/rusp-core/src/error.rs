use std::io;

use crate::crypto::Role;
use crate::util::peer_reason;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),

    #[error("invalid code: {0}")]
    InvalidCode(String),

    #[error("could not reach relay {addr}: {source}")]
    RelayUnreachable { addr: String, source: io::Error },

    #[error("relay refused the connection: {0}")]
    Relay(String),

    #[error("the code is in use by another transfer; try again in a moment")]
    CodeInUse,

    #[error("no peer showed up for this code")]
    NoPeer,

    #[error("no way to reach the other side: LAN discovery is off and no relay is configured")]
    NoTransport,

    #[error("key exchange failed: the code is wrong, or someone tampered with the connection")]
    BadCode,

    /// The two sides' codes didn't match. A code allows one try, so it is
    /// spent either way.
    #[error("{}", match .0 {
        Role::Sender => "someone entered a wrong code, so this code stopped working. Send again for a new code",
        Role::Receiver => "that code didn't match. Ask for a new code",
    })]
    WrongCode(Role),

    /// More than one sender nearby answered for the code's room.
    #[error(
        "two devices nearby are using codes that start with {0}. Ask the sender for a new code"
    )]
    Ambiguous(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("the transfer was declined{}", if .0.is_empty() { String::new() } else { format!(": {}", .0) })]
    Declined(String),

    /// The other side cancelled, with its reason, if it gave one.
    #[error("the other side cancelled the transfer{}", if .0.is_empty() { String::new() } else { format!(": {}", .0) })]
    PeerCancelled(String),

    /// This side cancelled, through the [`Cancel`](crate::Cancel) in its options.
    #[error("cancelled")]
    Cancelled,

    /// The link to the other side broke without a word from it: it crashed,
    /// is an older build that just hangs up, or the network went away. The
    /// error underneath is for the log.
    #[error("the connection to the other device was lost")]
    ConnectionLost(#[source] io::Error),

    #[error("the other side reported an error: {0}")]
    Remote(String),

    #[error("integrity check failed for {0}")]
    HashMismatch(String),

    #[error("refusing unsafe path in offer: {0:?}")]
    UnsafePath(String),

    #[error("{0}")]
    Input(String),

    #[error("the other device is busy with another transfer; try again in a moment")]
    Busy,

    #[error("nobody answered on the other device")]
    NoAnswer,

    /// The device that answered isn't the one picked: its key differs.
    #[error("device identity changed: the device that answered isn't the one you picked")]
    IdentityChanged,

    #[error("{0} isn't there any more; look for it again")]
    DeviceGone(String),

    /// Nothing answered at the addresses the device was last seen at: it
    /// went away, or moved to new ones. The error underneath is for the log.
    #[error("couldn't reach {0}")]
    Unreachable(String, #[source] io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn protocol(msg: impl Into<String>) -> Self {
        Error::Protocol(msg.into())
    }

    /// The other side cancelled for `reason`, tidied up to be shown and
    /// logged.
    pub(crate) fn peer_cancelled(reason: &str) -> Self {
        Error::PeerCancelled(peer_reason(reason))
    }

    /// This error as [`ConnectionLost`](Error::ConnectionLost) when all it
    /// says is that the link to the other side broke. Only for errors from
    /// a transfer under way, where that is what such an error means.
    pub(crate) fn lost(self) -> Self {
        match self {
            Error::Io(e) if broke(&e) => {
                tracing::info!("the connection to the other device was lost: {e}");
                Error::ConnectionLost(e)
            }
            e => e,
        }
    }
}

/// Whether `e` says the connection broke: closed, reset or aborted by the
/// other end, or gone with the network.
pub(crate) fn broke(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::TimedOut
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    )
}
