//! Messages exchanged inside the encrypted channel.
//!
//! Frame kinds: [`KIND_MSG`] carries a JSON [`Msg`]; [`KIND_DATA`] carries raw
//! file bytes for the file most recently announced with [`Msg::FileStart`].
//!
//! ```text
//! sender                          receiver
//!   Offer ───────────────────────────▶
//!   ◀─────────────── Accept{resume} | Decline
//!   FileStart, data…, FileEnd{hash} ─▶   (per file)
//!   Done ────────────────────────────▶
//!   ◀──────────────────────── Finished
//! ```

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

pub const PROTOCOL_VERSION: u32 = 1;
pub const KIND_MSG: u8 = 0;
pub const KIND_DATA: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileMeta {
    /// Relative path with `/` separators, e.g. `photos/2024/beach.jpg`.
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Offer {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub files: Vec<FileMeta>,
    /// Empty directories, so folder structure survives the trip.
    #[serde(default)]
    pub dirs: Vec<String>,
    #[serde(default)]
    pub text: Option<String>,
}

impl Offer {
    pub fn total_size(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

/// What the receiver already has of a file from an interrupted transfer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resume {
    pub offset: u64,
    /// BLAKE3 of the first `offset` bytes, hex.
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Msg {
    Offer(Offer),
    Accept {
        resume: Vec<Option<Resume>>,
    },
    Decline {
        reason: String,
    },
    FileStart {
        index: u32,
        offset: u64,
    },
    /// `hash` is the BLAKE3 of the whole file, hex.
    FileEnd {
        index: u32,
        hash: String,
    },
    Done,
    Finished,
    Error {
        message: String,
    },
}

impl Msg {
    pub fn decode(bytes: &[u8]) -> Result<Msg> {
        serde_json::from_slice(bytes).map_err(|e| Error::protocol(format!("bad message: {e}")))
    }

    pub(crate) fn unexpected(&self) -> Error {
        let name = match self {
            Msg::Offer(_) => "offer",
            Msg::Accept { .. } => "accept",
            Msg::Decline { .. } => "decline",
            Msg::FileStart { .. } => "file_start",
            Msg::FileEnd { .. } => "file_end",
            Msg::Done => "done",
            Msg::Finished => "finished",
            Msg::Error { .. } => "error",
        };
        Error::protocol(format!("unexpected message: {name}"))
    }
}
