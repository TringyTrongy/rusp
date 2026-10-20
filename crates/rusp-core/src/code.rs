//! Code phrases.
//!
//! A code looks like `4821-orbit-velvet-candle`. The first two segments (the
//! "nameplate") are hashed into the room id the relay and LAN discovery use to
//! pair the two sides. The full phrase is the SPAKE2 password, so the segments
//! after the nameplate never leave the device in any form an eavesdropper can
//! brute-force offline: an attacker gets exactly one online guess per transfer.

use std::fmt;

use rand::{Rng, rngs::OsRng, seq::SliceRandom};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

pub const DEFAULT_WORDS: usize = 3;

pub type RoomId = [u8; 32];

#[derive(Clone, PartialEq, Eq)]
pub struct Code(String);

impl Code {
    /// Generate a random code with `words` words after the 4-digit nameplate.
    pub fn generate(words: usize) -> Code {
        let words = words.clamp(2, 8);
        let list = bip39::Language::English.word_list();
        let mut rng = OsRng;
        let mut s = format!("{:04}", rng.gen_range(0..10_000u32));
        for _ in 0..words {
            s.push('-');
            s.push_str(list.choose(&mut rng).expect("non-empty word list"));
        }
        Code(s)
    }

    /// Parse and normalise user input: case, surrounding space and the
    /// separator (spaces or dashes) don't matter.
    pub fn parse(input: &str) -> Result<Code> {
        let parts: Vec<String> = input
            .split(|c: char| c.is_whitespace() || c == '-')
            .filter(|p| !p.is_empty())
            .map(str::to_lowercase)
            .collect();
        if parts.len() < 3 {
            return Err(Error::InvalidCode(
                "expected at least three parts, like 1234-word-word".into(),
            ));
        }
        let code = parts.join("-");
        if code.len() < 8 {
            return Err(Error::InvalidCode("too short to be safe".into()));
        }
        Ok(Code(code))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The public part of the code, hashed. Used to find the peer.
    pub fn room(&self) -> RoomId {
        let mut parts = self.0.splitn(3, '-');
        let a = parts.next().unwrap_or_default();
        let b = parts.next().unwrap_or_default();
        Sha256::new()
            .chain_update(b"rusp/room/v1\0")
            .chain_update(a.as_bytes())
            .chain_update(b"-")
            .chain_update(b.as_bytes())
            .finalize()
            .into()
    }

    pub(crate) fn password(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Code(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_codes_parse_back() {
        let c = Code::generate(3);
        assert_eq!(c.as_str().split('-').count(), 4);
        assert_eq!(Code::parse(c.as_str()).unwrap(), c);
    }

    #[test]
    fn parse_normalises() {
        let c = Code::parse("  1234 Orbit-VELVET  candle ").unwrap();
        assert_eq!(c.as_str(), "1234-orbit-velvet-candle");
    }

    #[test]
    fn room_ignores_secret_words() {
        let a = Code::parse("1234-orbit-velvet-candle").unwrap();
        let b = Code::parse("1234-orbit-other-words").unwrap();
        let c = Code::parse("1235-orbit-velvet-candle").unwrap();
        assert_eq!(a.room(), b.room());
        assert_ne!(a.room(), c.room());
    }

    #[test]
    fn rejects_short_codes() {
        assert!(Code::parse("1234").is_err());
        assert!(Code::parse("12-ab").is_err());
        assert!(Code::parse("1-a-b").is_err());
    }
}
