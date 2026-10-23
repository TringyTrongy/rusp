use std::io;

use crate::crypto::Role;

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

    #[error("the other side cancelled the transfer{}", if .0.is_empty() { String::new() } else { format!(": {}", .0) })]
    Cancelled(String),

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
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn protocol(msg: impl Into<String>) -> Self {
        Error::Protocol(msg.into())
    }
}
