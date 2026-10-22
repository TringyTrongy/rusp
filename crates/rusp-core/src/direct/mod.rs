//! Direct Wi-Fi links between the two devices: the plan the receiver picks,
//! the credentials the host hands the joiner, and how a failure is reported.
//!
//! Credentials only ever travel inside the encrypted channel. The passphrase
//! is wiped from memory when dropped and never shows up in `Debug` output.

mod caps;

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

pub use caps::{DirectCaps, HostKind, JoinKind, Perm};

/// One end of the transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Sender,
    Receiver,
}

/// Where setting up a direct link failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// The plan goes against this device's settings.
    Policy,
    /// The permission the role needs was refused.
    Permission,
    /// Bringing up the network.
    Host,
    /// Joining the network.
    Join,
    /// Connecting and authenticating over the new network.
    Link,
    #[serde(other)]
    Other,
}

/// Which band a direct link's network should use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Band {
    #[serde(rename = "2.4ghz")]
    TwoGhz,
    #[serde(rename = "5ghz")]
    FiveGhz,
    #[serde(rename = "6ghz")]
    SixGhz,
    /// Whatever the host prefers. Also stands in for bands this build
    /// doesn't know.
    #[default]
    #[serde(rename = "auto", other)]
    Auto,
}

/// Who hosts a direct link's network and how the other side joins it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectPlan {
    /// Numbers the attempts within one transfer.
    #[serde(rename = "gen")]
    pub generation: u32,
    pub host: Side,
    pub host_kind: HostKind,
    pub join_kind: JoinKind,
    #[serde(default)]
    pub band: Band,
    #[serde(default)]
    pub freq_mhz: Option<u32>,
}

/// What the joiner needs to reach the host's network and listener.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkCredentials {
    pub ssid: String,
    pub passphrase: Secret,
    #[serde(default)]
    pub band: Band,
    #[serde(default)]
    pub freq_mhz: Option<u32>,
    pub addrs: Vec<IpAddr>,
    pub port: u16,
}

impl fmt::Debug for LinkCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkCredentials")
            .field("ssid", &self.ssid)
            .field("passphrase", &format_args!("<redacted>"))
            .field("band", &self.band)
            .field("freq_mhz", &self.freq_mhz)
            .field("addrs", &self.addrs)
            .field("port", &self.port)
            .finish()
    }
}

/// A string that is wiped from memory when dropped and never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: String) -> Secret {
        Secret(Zeroizing::new(s))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Secret, D::Error> {
        String::deserialize(d).map(Secret::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Msg;

    #[test]
    fn credentials_never_print_the_passphrase() {
        let pass = "Zq81pLmN0aBcDeFgHiJkLmNo";
        let creds = LinkCredentials {
            ssid: "DIRECT-xy12345678".into(),
            passphrase: Secret::new(pass.into()),
            band: Band::FiveGhz,
            freq_mhz: Some(5745),
            addrs: vec!["192.168.137.1".parse().unwrap()],
            port: 41_000,
        };
        let msg = Msg::DirectHostUp {
            generation: 1,
            creds: creds.clone(),
        };
        for shown in [
            format!("{creds:?}"),
            format!("{creds:#?}"),
            format!("{msg:?}"),
            format!("{:?}", creds.passphrase),
        ] {
            assert!(!shown.contains(pass), "{shown}");
            assert!(shown.contains("<redacted>"), "{shown}");
        }
        assert!(format!("{creds:?}").contains("DIRECT-xy12345678"));

        // It still travels inside the channel.
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains(pass));
        let Msg::DirectHostUp { creds: back, .. } = Msg::decode(json.as_bytes()).unwrap() else {
            panic!()
        };
        assert_eq!(back.passphrase.expose(), pass);
    }
}
