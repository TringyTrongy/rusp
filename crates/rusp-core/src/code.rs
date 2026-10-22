//! Codes.
//!
//! The default code is six digits, written `482-913` and shown as `482 913`.
//! The first two digits are hashed into the room id the relay and LAN
//! discovery use to pair the two sides; the six digits are the SPAKE2
//! password. The last four digits never leave the device in any form an
//! eavesdropper can brute-force offline, so an attacker gets one online guess
//! per code, a 1-in-10,000 chance, and a wrong guess ends the code visibly on
//! both ends.
//!
//! Word codes like `4821-orbit-velvet-candle` remain available for more
//! strength: there the first two segments pick the room and the full phrase is
//! the password, exactly as in v0.1, so either version receives from the other.

use std::fmt;

use rand::{Rng, rngs::OsRng, seq::SliceRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::PakeParams;
use crate::error::{Error, Result};

/// Digits in a numeric code.
pub const DIGITS: usize = 6;
/// Leading digits of a numeric code that pick the room.
const ROOM_DIGITS: usize = 2;
pub const DEFAULT_WORDS: usize = 3;
/// Separators people put between digits, all ignored.
const DIGIT_SEPARATORS: [char; 3] = ['-', '.', '·'];

pub type RoomId = [u8; 32];

#[derive(Clone, PartialEq, Eq)]
pub struct Code {
    /// Canonical form: `482-913`, or `1234-orbit-velvet-candle`.
    s: String,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The six digits, without a separator: the password.
    Digits([u8; DIGITS]),
    Words,
}

/// The kind of code a send gets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeStyle {
    /// Six digits, like `482 913`.
    #[default]
    Digits,
    /// A 4-digit nameplate and this many words (2 to 8).
    Words(u8),
}

impl CodeStyle {
    /// A random code of this kind.
    pub fn generate(self) -> Code {
        match self {
            CodeStyle::Digits => Code::generate(),
            CodeStyle::Words(n) => Code::generate_words(n.into()),
        }
    }
}

impl fmt::Display for CodeStyle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodeStyle::Digits => write!(f, "{DIGITS} digits"),
            CodeStyle::Words(n) => write!(f, "{n} words"),
        }
    }
}

impl Code {
    /// Generate a random six-digit code.
    pub fn generate() -> Code {
        let n = OsRng.gen_range(0..1_000_000u32);
        let digits: [u8; DIGITS] = format!("{n:06}").into_bytes().try_into().unwrap();
        Code::from_digits(digits)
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
        Code {
            s,
            kind: Kind::Words,
        }
    }

    fn from_digits(digits: [u8; DIGITS]) -> Code {
        let text = std::str::from_utf8(&digits).expect("ASCII digits");
        Code {
            s: format!("{}-{}", &text[..3], &text[3..]),
            kind: Kind::Digits(digits),
        }
    }

    /// Parse and normalise user input: case, surrounding space and the
    /// separators don't matter. Six digits make a numeric code, whatever
    /// separates them; anything else follows the word rules of v0.1.
    pub fn parse(input: &str) -> Result<Code> {
        let digits: String = input
            .chars()
            .filter(|c| !c.is_whitespace() && !DIGIT_SEPARATORS.contains(c))
            .collect();
        let all_digits = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        if all_digits && let Ok(d) = <[u8; DIGITS]>::try_from(digits.as_bytes()) {
            return Ok(Code::from_digits(d));
        }
        // v0.1 took any phrase of three parts, so a chosen code made only of
        // digits, like 1234-5678-9012, still has to reach a v0.1 peer.
        Code::parse_words(input).map_err(|e| {
            if all_digits {
                Error::InvalidCode(format!("a code has {DIGITS} digits, like 482 913"))
            } else {
                e
            }
        })
    }

    fn parse_words(input: &str) -> Result<Code> {
        let parts: Vec<String> = input
            .split(|c: char| c.is_whitespace() || c == '-')
            .filter(|p| !p.is_empty())
            .map(str::to_lowercase)
            .collect();
        if parts.len() < 3 {
            return Err(Error::InvalidCode(
                "expected 6 digits like 482 913, or a word code like 1234-word-word".into(),
            ));
        }
        let code = parts.join("-");
        if code.len() < 8 {
            return Err(Error::InvalidCode("too short to be safe".into()));
        }
        Ok(Code {
            s: code,
            kind: Kind::Words,
        })
    }

    /// The canonical form, `482-913` or `1234-orbit-velvet-candle`.
    pub fn as_str(&self) -> &str {
        &self.s
    }

    /// The code as people read it: `482 913`, or a word code as it is.
    pub fn grouped(&self) -> String {
        match self.kind {
            Kind::Digits(_) => self.s.replace('-', " "),
            Kind::Words => self.s.clone(),
        }
    }

    /// The code as one word on a command line: `482913`, or a word code as it is.
    pub fn compact(&self) -> &str {
        match &self.kind {
            Kind::Digits(d) => std::str::from_utf8(d).expect("ASCII digits"),
            Kind::Words => &self.s,
        }
    }

    /// The part of the code that picks the room, which anyone nearby can
    /// learn: the first two digits, or the first two segments of a word code.
    pub fn prefix(&self) -> &str {
        match self.kind {
            Kind::Digits(_) => &self.s[..ROOM_DIGITS],
            Kind::Words => {
                let end = self
                    .s
                    .match_indices('-')
                    .nth(1)
                    .map_or(self.s.len(), |m| m.0);
                &self.s[..end]
            }
        }
    }

    /// Whether this is a six-digit code (rather than a word code).
    pub fn is_numeric(&self) -> bool {
        matches!(self.kind, Kind::Digits(_))
    }

    /// The public part of the code, hashed. Used to find the peer.
    pub fn room(&self) -> RoomId {
        if let Kind::Digits(d) = &self.kind {
            return Sha256::new()
                .chain_update(b"rusp/room/v2\0")
                .chain_update(&d[..ROOM_DIGITS])
                .finalize()
                .into();
        }
        let mut parts = self.s.splitn(3, '-');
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

    /// What the key exchange runs on. Digit codes have parameters of their
    /// own, with only the digits as the password; word codes keep v0.1's, so
    /// either version can receive from the other.
    pub(crate) fn pake_params(&self) -> PakeParams<'_> {
        match &self.kind {
            Kind::Digits(d) => PakeParams {
                password: d,
                identity: b"rusp/v2-digits",
                salt: b"rusp/v2-digits",
            },
            Kind::Words => PakeParams {
                password: self.s.as_bytes(),
                identity: b"rusp/v1",
                salt: b"rusp/v1",
            },
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.s)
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

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn generated_codes_are_six_digits_and_parse_back() {
        for _ in 0..200 {
            let c = Code::generate();
            assert!(c.is_numeric());
            assert_eq!(c.as_str().len(), 7);
            assert_eq!(c.compact().len(), DIGITS);
            assert_eq!(Code::parse(c.as_str()).unwrap(), c);
        }
    }

    #[test]
    fn numeric_codes_accept_any_grouping() {
        let want = Code::parse("482-913").unwrap();
        for input in [
            "482913",
            "482 913",
            " 482913 ",
            " 482 913 ",
            "48 29 13",
            "4-8-2-9-1-3",
            "482.913",
            "482·913",
        ] {
            assert_eq!(Code::parse(input).unwrap(), want, "{input}");
        }
        assert_eq!(want.as_str(), "482-913");
        assert_eq!(want.grouped(), "482 913");
        assert_eq!(want.compact(), "482913");
        assert_eq!(want.prefix(), "48");
    }

    #[test]
    fn digits_alone_are_the_password() {
        let p = Code::parse("482 913").unwrap();
        let p = p.pake_params();
        assert_eq!(p.password, b"482913");
        assert_eq!(p.identity, b"rusp/v2-digits");
        assert_eq!(p.salt, b"rusp/v2-digits");
    }

    #[test]
    fn word_codes_keep_the_v1_key_exchange() {
        let c = Code::parse("1234-orbit-velvet-candle").unwrap();
        let p = c.pake_params();
        assert_eq!(p.password, b"1234-orbit-velvet-candle");
        assert_eq!(p.identity, b"rusp/v1");
        assert_eq!(p.salt, b"rusp/v1");
    }

    #[test]
    fn room_golden_vectors() {
        // SHA-256("rusp/room/v2\0" ‖ "48")
        assert_eq!(
            hex(&Code::parse("482 913").unwrap().room()),
            "e11719c66d4c9495d7b790b33467284b1c114640642a4acc68f42574590e1a1f"
        );
        // SHA-256("rusp/room/v1\0" ‖ "1234-orbit"), as v0.1 derives it.
        assert_eq!(
            hex(&Code::parse("1234-orbit-velvet-candle").unwrap().room()),
            "48e09b13a22f499a3e627ad6ef7741752bc0873f723ff6f6783dadf24255e9eb"
        );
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
        let digit_rooms: Vec<RoomId> = (0..100)
            .map(|p| Code::parse(&format!("{p:02}0000")).unwrap().room())
            .collect();
        for p in 0..100 {
            for word in [
                format!("{p:02}-0000-word"),
                format!("{p:02}-word-word"),
                format!("{:04}-{p:02}-word", p * 100),
            ] {
                let w = Code::parse(&word).unwrap();
                assert!(!w.is_numeric());
                assert!(!digit_rooms.contains(&w.room()), "{word}");
            }
        }
    }

    #[test]
    fn word_codes_still_work() {
        let c = Code::generate_words(3);
        assert!(!c.is_numeric());
        assert_eq!(c.as_str().split('-').count(), 4);
        assert_eq!(Code::parse(c.as_str()).unwrap(), c);
        assert_eq!(c.grouped(), c.as_str());
        assert_eq!(c.compact(), c.as_str());
        let p = Code::parse("  1234 Orbit-VELVET  candle ").unwrap();
        assert_eq!(p.as_str(), "1234-orbit-velvet-candle");
        assert_eq!(p.prefix(), "1234-orbit");
    }

    #[test]
    fn chosen_codes_of_other_digit_counts_keep_the_v1_rules() {
        // v0.1 accepted `--code 1234-5678-9012`; a v0.2 peer must meet it.
        let c = Code::parse("1234 5678-9012").unwrap();
        assert!(!c.is_numeric());
        assert_eq!(c.as_str(), "1234-5678-9012");
        assert_eq!(c.compact(), "1234-5678-9012");
        assert_eq!(c.pake_params().password, b"1234-5678-9012");
        assert_eq!(c.pake_params().identity, b"rusp/v1");
        // SHA-256("rusp/room/v1\0" ‖ "1234-5678"), as v0.1 derives it.
        assert_eq!(
            hex(&c.room()),
            "beee963194aa1d9fd5b3bd3434bc9d0034c1ac81e386cf3ac9f76b4f2d168568"
        );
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
    fn code_styles_generate_their_kind() {
        assert!(CodeStyle::Digits.generate().is_numeric());
        let w = CodeStyle::Words(4).generate();
        assert_eq!(w.as_str().split('-').count(), 5);
        assert_eq!(CodeStyle::default(), CodeStyle::Digits);
        assert_eq!(CodeStyle::Words(4).to_string(), "4 words");
    }

    #[test]
    fn rejects_bad_codes() {
        assert!(Code::parse("1234").is_err());
        assert!(Code::parse("48291").is_err());
        assert!(Code::parse("482 91").is_err());
        assert!(Code::parse("4829131").is_err());
        assert!(Code::parse("482 9131").is_err());
        assert!(Code::parse("12-ab").is_err());
        assert!(Code::parse("1-a-b").is_err());
        assert!(Code::parse("12-34-5").is_err());
        assert!(Code::parse("").is_err());
        assert!(Code::parse(" - ").is_err());
        for input in ["48291", "482 9131", "12-34-5"] {
            assert_eq!(
                Code::parse(input).unwrap_err().to_string(),
                "invalid code: a code has 6 digits, like 482 913",
                "{input}"
            );
        }
    }
}
