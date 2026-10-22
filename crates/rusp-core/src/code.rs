//! Codes.
//!
//! The default code is six digits, written `482-913`. The first two digits are
//! hashed into the room id the relay and LAN discovery use to pair the two
//! sides; all six are the SPAKE2 password. The last four digits never leave the
//! device in any form an eavesdropper can brute-force offline, so an attacker
//! gets one online guess per transfer, a 1-in-10,000 chance, and a wrong guess
//! fails the transfer visibly on both ends.
//!
//! Word codes like `4821-orbit-velvet-candle` remain available for more
//! strength: there the first two segments pick the room and the full phrase is
//! the password.

use std::fmt;

use rand::{Rng, rngs::OsRng, seq::SliceRandom};
use sha2::{Digest, Sha256};

use crate::crypto::PakeParams;
use crate::error::{Error, Result};

/// Digits in a numeric code.
pub const DIGITS: usize = 6;
/// Leading digits of a numeric code that pick the room.
const ROOM_DIGITS: usize = 2;
pub const DEFAULT_WORDS: usize = 3;

pub type RoomId = [u8; 32];

#[derive(Clone, PartialEq, Eq)]
pub struct Code(String);

impl Code {
    /// Generate a random six-digit code.
    pub fn generate() -> Code {
        let n = OsRng.gen_range(0..1_000_000u32);
        Code(format!("{:03}-{:03}", n / 1000, n % 1000))
    }

    /// Generate a random word code: a 4-digit nameplate and `words` words.
    pub fn generate_words(words: usize) -> Code {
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
    /// separators (spaces or dashes) don't matter.
    pub fn parse(input: &str) -> Result<Code> {
        let parts: Vec<String> = input
            .split(|c: char| c.is_whitespace() || c == '-')
            .filter(|p| !p.is_empty())
            .map(str::to_lowercase)
            .collect();
        if !parts.is_empty() && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit())) {
            let digits = parts.concat();
            if digits.len() != DIGITS {
                return Err(Error::InvalidCode(format!(
                    "a code has {DIGITS} digits, like 482 913"
                )));
            }
            return Ok(Code(format!("{}-{}", &digits[..3], &digits[3..])));
        }
        if parts.len() < 3 {
            return Err(Error::InvalidCode(
                "expected 6 digits like 482 913, or a word code like 1234-word-word".into(),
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

    /// Whether this is a six-digit code (rather than a word code).
    pub fn is_numeric(&self) -> bool {
        self.0.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    }

    /// The public part of the code, hashed. Used to find the peer.
    pub fn room(&self) -> RoomId {
        if self.is_numeric() {
            return Sha256::new()
                .chain_update(b"rusp/room/v2\0")
                .chain_update(&self.0.as_bytes()[..ROOM_DIGITS])
                .finalize()
                .into();
        }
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

    /// What the key exchange runs on. Word codes keep v0.1's parameters, so
    /// either version can receive from the other.
    pub(crate) fn pake_params(&self) -> PakeParams<'_> {
        PakeParams {
            password: self.0.as_bytes(),
            identity: b"rusp/v1",
            salt: b"rusp/v1",
        }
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
    fn generated_codes_are_six_digits_and_parse_back() {
        for _ in 0..200 {
            let c = Code::generate();
            assert!(c.is_numeric());
            assert_eq!(c.as_str().len(), 7);
            assert_eq!(c.as_str().replace('-', "").len(), DIGITS);
            assert_eq!(Code::parse(c.as_str()).unwrap(), c);
        }
    }

    #[test]
    fn numeric_codes_accept_any_grouping() {
        let want = Code::parse("482-913").unwrap();
        for input in ["482913", " 482 913 ", "48 29 13", "4-8-2-9-1-3"] {
            assert_eq!(Code::parse(input).unwrap(), want, "{input}");
        }
        assert_eq!(want.as_str(), "482-913");
    }

    #[test]
    fn numeric_room_uses_only_the_first_two_digits() {
        let a = Code::parse("482 913").unwrap();
        let b = Code::parse("480 000").unwrap();
        let c = Code::parse("492 913").unwrap();
        assert_eq!(a.room(), b.room());
        assert_ne!(a.room(), c.room());
        assert_ne!(a.pake_params().password, b.pake_params().password);
    }

    #[test]
    fn numeric_and_word_rooms_never_meet() {
        let n = Code::parse("123-456").unwrap();
        let w = Code::parse("12-3456-word").unwrap();
        assert_ne!(n.room(), w.room());
    }

    #[test]
    fn word_codes_still_work() {
        let c = Code::generate_words(3);
        assert!(!c.is_numeric());
        assert_eq!(c.as_str().split('-').count(), 4);
        assert_eq!(Code::parse(c.as_str()).unwrap(), c);
        let p = Code::parse("  1234 Orbit-VELVET  candle ").unwrap();
        assert_eq!(p.as_str(), "1234-orbit-velvet-candle");
    }

    #[test]
    fn word_room_ignores_secret_words() {
        let a = Code::parse("1234-orbit-velvet-candle").unwrap();
        let b = Code::parse("1234-orbit-other-words").unwrap();
        let c = Code::parse("1235-orbit-velvet-candle").unwrap();
        assert_eq!(a.room(), b.room());
        assert_ne!(a.room(), c.room());
    }

    #[test]
    fn rejects_bad_codes() {
        assert!(Code::parse("1234").is_err());
        assert!(Code::parse("4829131").is_err());
        assert!(Code::parse("12-ab").is_err());
        assert!(Code::parse("1-a-b").is_err());
        assert!(Code::parse("").is_err());
    }
}
