use std::io;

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

    #[error("this code's room is already in use on the relay")]
    RoomBusy,

    #[error("no peer showed up for this code")]
    NoPeer,

    #[error("no way to reach the other side: LAN discovery is off and no relay is configured")]
    NoTransport,

    #[error("key exchange failed: the code is wrong, or someone tampered with the connection")]
    BadCode,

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
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn protocol(msg: impl Into<String>) -> Self {
        Error::Protocol(msg.into())
    }
}
