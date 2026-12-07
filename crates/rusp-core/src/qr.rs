//! What a scanned QR code asks for: a sender's code to receive with, or a
//! receiving device to send to.

use crate::code::Code;
use crate::direct::{Invite, read_qr};
use crate::nearby::Target;

/// A QR code, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scanned {
    /// A sender's code, and the network it offers when there is one.
    Code {
        code: String,
        invite: Option<Invite>,
    },
    /// A receiving device to send to.
    SendTo(Box<Target>),
    /// A Rusp code that a later version wrote.
    Newer,
    NotRusp,
}

/// Read scanned QR text.
pub fn read(text: &str) -> Scanned {
    let text = text.trim();
    match version(text) {
        Some(("RUSPR", "1")) => match Target::decode(text) {
            Some(t) => Scanned::SendTo(Box::new(t)),
            None => Scanned::NotRusp,
        },
        Some(("RUSP", "1")) => {
            let (code, invite) = read_qr(text);
            Scanned::Code { code, invite }
        }
        Some(_) => Scanned::Newer,
        None if Code::parse(text).is_ok() => Scanned::Code {
            code: text.to_string(),
            invite: None,
        },
        None => Scanned::NotRusp,
    }
}

/// `("RUSPR", "1")` for text that starts `RUSPR1:`, in any case: the kind
/// and its version, digits only.
fn version(text: &str) -> Option<(&'static str, &str)> {
    let (head, _) = text.split_once(':')?;
    let upper = head.to_ascii_uppercase();
    let (kind, n) = if let Some(n) = upper.strip_prefix("RUSPR") {
        ("RUSPR", n)
    } else {
        ("RUSP", upper.strip_prefix("RUSP")?)
    };
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((kind, &head[head.len() - n.len()..]))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::direct::{HostKind, Secret};
    use crate::nearby::advert::Caps;
    use crate::protocol::Platform;

    fn target() -> Target {
        Target {
            key: [9; 32],
            platform: Platform::Android,
            tag: [5, 6, 7, 8],
            caps: Caps::default(),
            addrs: vec![Ipv4Addr::new(192, 168, 1, 30)],
            name: "Pixel".into(),
            invite: None,
        }
    }

    #[test]
    fn each_kind_of_code_reads_as_itself() {
        let t = target();
        assert_eq!(read(&t.encode()), Scanned::SendTo(Box::new(t.clone())));
        assert_eq!(
            read(&t.encode().to_lowercase()),
            Scanned::SendTo(Box::new(t))
        );

        let invite = Invite {
            host_kind: HostKind::WfdGroup,
            ssid: "DIRECT-xy12345678".into(),
            passphrase: Secret::new("Zq81pLmN0aBcDeFgHiJkLmNo".into()),
            freq_mhz: Some(5745),
            owner_name: None,
            owner_addr: None,
        };
        let text = crate::direct::qr_text("482913", Some(invite.encode().expose()));
        assert_eq!(
            read(&text),
            Scanned::Code {
                code: "482913".into(),
                invite: Some(invite)
            }
        );
        assert_eq!(
            read(" 7-apple-tree "),
            Scanned::Code {
                code: "7-apple-tree".into(),
                invite: None
            }
        );
        let words = Code::generate_words(3).to_string();
        assert!(matches!(read(&words), Scanned::Code { invite: None, .. }));
    }

    #[test]
    fn later_versions_and_strangers_are_told_apart() {
        assert_eq!(read("RUSPR2:ABCDEF"), Scanned::Newer);
        assert_eq!(read("ruspr12:ABCDEF"), Scanned::Newer);
        assert_eq!(read("RUSP2:482913"), Scanned::Newer);
        assert_eq!(read("RUSPR1:NOTATARGET1"), Scanned::NotRusp);
        assert_eq!(read("RUSPR1:"), Scanned::NotRusp);
        assert_eq!(read("RUSPRX:ABC"), Scanned::NotRusp);
        assert_eq!(read("RUSP:ABC"), Scanned::NotRusp);
        assert_eq!(read("https://example.com/"), Scanned::NotRusp);
        assert_eq!(read("WIFI:S:home;T:WPA;P:secret;;"), Scanned::NotRusp);
        assert_eq!(read(""), Scanned::NotRusp);
    }

    #[test]
    fn older_readers_never_take_a_receivers_code_for_a_code() {
        let text = target().encode();
        assert!(Code::parse(&text).is_err());
        // An older build reads it as a plain code, which then fails to parse.
        let (code, invite) = read_qr(&text);
        assert!(invite.is_none());
        assert!(Code::parse(&code).is_err());
    }
}
