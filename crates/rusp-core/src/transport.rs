//! Getting a byte stream to the peer: LAN first, relay otherwise.
//!
//! A sender reserves before it shows: it takes its place on the relay and
//! asks the local network whether its room is taken, and only then announces
//! the code with [`Event::Code`]. A drawn code whose room is taken is replaced
//! before anyone sees it. Nobody can know a code that hasn't been shown, so a
//! peer that pairs with the sender before that is squatting on the room: the
//! sender hangs up without starting the key exchange, which would spend the
//! code, and draws another.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use tokio::net::TcpStream;

use crate::code::{Code, CodeStyle, RoomId};
use crate::crypto::Role;
use crate::direct::{DirectHandle, Timeouts};
use crate::error::{Error, Result};
use crate::events::{Event, EventSink, Via};
use crate::relay::Reservation;
use crate::transfer::Cancel;
use crate::util::{Redacted, normalize_relay};
use crate::{lan, relay};

#[derive(Clone)]
pub struct Options {
    /// `host:port` of a relay. `None` = local network only.
    pub relay: Option<String>,
    pub relay_password: Option<String>,
    /// Try a direct connection on the local network.
    pub lan: bool,
    pub discovery_port: u16,
    /// Receiver: how long to look on the LAN before falling back to the relay.
    pub lan_search: Duration,
    /// Receiver: how long to wait at the relay for the sender.
    pub peer_timeout: Duration,
    /// What this device can do towards a direct Wi-Fi link. `None` means it
    /// never offers or joins one, so a transfer stays on its first link.
    pub direct: Option<DirectHandle>,
    /// How long each step of setting up a direct link may take.
    pub timeouts: Timeouts,
    /// Sender with a [`direct`](Self::direct) provider: also bring up a
    /// network for receivers that share none with this device, announced
    /// with [`Event::Invite`] for the QR code. Only for frontends that show
    /// one.
    pub invite: bool,
    /// Stops the transfer these options are given to; a fresh one per
    /// [`Options::default`], shared by clones.
    pub cancel: Cancel,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            relay: crate::BUILTIN_RELAY.map(Into::into),
            relay_password: None,
            lan: true,
            discovery_port: crate::DEFAULT_PORT,
            lan_search: Duration::from_millis(1500),
            peer_timeout: Duration::from_secs(60),
            direct: None,
            timeouts: Timeouts::default(),
            invite: false,
            cancel: Cancel::new(),
        }
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("relay", &self.relay)
            .field("relay_password", &Redacted(&self.relay_password))
            .field("lan", &self.lan)
            .field("discovery_port", &self.discovery_port)
            .field("lan_search", &self.lan_search)
            .field("peer_timeout", &self.peer_timeout)
            .field("direct", &self.direct)
            .field("timeouts", &self.timeouts)
            .field("invite", &self.invite)
            .field("cancel", &self.cancel)
            .finish()
    }
}

impl Options {
    fn relay_addr(&self) -> Option<String> {
        self.relay
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(normalize_relay)
    }
}

/// How long a sender listens for another sender of its room on the LAN.
const LAN_CHECK: Duration = Duration::from_millis(300);
/// The code is shown by then even if the relay hasn't answered.
const SHOW_WITHIN: Duration = Duration::from_millis(1500);
/// New codes one send may draw after its first.
const MAX_REDRAWS: usize = 5;
/// Squatters met in one send before telling the user about them.
const SQUATTERS_TO_WARN: usize = 3;

/// Where a sender's code comes from.
#[derive(Clone, Copy)]
pub(crate) enum CodeChoice<'a> {
    /// The user's own: shown as it is and never replaced, and a peer that is
    /// already waiting for it is welcome.
    Fixed(&'a Code),
    /// Drawn here, and drawn again while the room it lands in is taken.
    New(CodeStyle),
}

/// Why a code was given up before anyone connected.
#[derive(PartialEq)]
enum Taken {
    /// Another sender holds the room, on the relay or nearby.
    Busy,
    /// A peer paired before the code was shown.
    Squatter,
}

enum Attempt {
    Connected(TcpStream, Via),
    Taken(Taken),
}

type Boxed<T> = Pin<Box<dyn Future<Output = T> + Send>>;

enum RelayStep {
    Off,
    Reserving(Boxed<Result<Reservation>>),
    Waiting(Boxed<Result<TcpStream>>),
}

enum RelayNews {
    Reserved(Result<Reservation>),
    Paired(Result<TcpStream>),
}

impl RelayStep {
    async fn next(&mut self) -> RelayNews {
        match self {
            RelayStep::Off => std::future::pending().await,
            RelayStep::Reserving(f) => RelayNews::Reserved(f.await),
            RelayStep::Waiting(f) => RelayNews::Paired(f.await),
        }
    }
}

enum LanStep {
    Off,
    Checking(Boxed<bool>),
    /// A beacon on this port, waiting for a knock. The wait outlives each
    /// turn of the loop, so a receiver midway through its hello stays.
    Listening(u16, Boxed<std::io::Result<(TcpStream, SocketAddr)>>),
}

enum LanNews {
    Checked { in_use: bool },
    Knock(std::io::Result<(TcpStream, SocketAddr)>),
}

impl LanStep {
    async fn next(&mut self) -> LanNews {
        match self {
            LanStep::Off => std::future::pending().await,
            LanStep::Checking(f) => LanNews::Checked { in_use: f.await },
            LanStep::Listening(_, f) => LanNews::Knock(f.await),
        }
    }
}

/// A sender between codes: which ways to the receiver still work, and
/// whether a code has been shown yet.
struct Sending<'a> {
    opts: &'a Options,
    events: &'a dyn EventSink,
    relay: Option<String>,
    lan: bool,
    shown: bool,
}

/// Wait for the receiver under the code `choice` gives, and return the
/// stream, how it arrived and the code it is for.
pub(crate) async fn sender_connect(
    opts: &Options,
    choice: CodeChoice<'_>,
    events: &dyn EventSink,
) -> Result<(TcpStream, Via, Code)> {
    let mut sending = Sending {
        opts,
        events,
        relay: opts.relay_addr(),
        lan: opts.lan,
        shown: false,
    };
    if !sending.lan && sending.relay.is_none() {
        return Err(Error::NoTransport);
    }
    let mut taken: Vec<RoomId> = Vec::new();
    let mut squatters = 0;
    loop {
        let code = match choice {
            CodeChoice::Fixed(c) => c.clone(),
            CodeChoice::New(style) => draw(style, &taken),
        };
        let fixed = matches!(choice, CodeChoice::Fixed(_));
        match sending.attempt(&code, fixed).await? {
            Attempt::Connected(stream, via) => return Ok((stream, via, code)),
            Attempt::Taken(_) if fixed => return Err(Error::CodeInUse),
            Attempt::Taken(why) => {
                if why == Taken::Squatter {
                    squatters += 1;
                    if squatters == SQUATTERS_TO_WARN {
                        events.emit(Event::Warning {
                            message: "Someone on this relay is occupying codes. Ask the relay \
                                      owner to set a password, or switch to word codes."
                                .into(),
                        });
                    }
                }
                taken.push(code.room());
                if taken.len() > MAX_REDRAWS {
                    return Err(Error::CodeInUse);
                }
            }
        }
    }
}

/// A new code whose room isn't one of `taken`.
fn draw(style: CodeStyle, taken: &[RoomId]) -> Code {
    loop {
        let code = style.generate();
        if !taken.contains(&code.room()) {
            return code;
        }
    }
}

impl Sending<'_> {
    /// Reserve the room of `code`, show the code, and wait for the receiver.
    async fn attempt(&mut self, code: &Code, fixed: bool) -> Result<Attempt> {
        let room = code.room();
        let opts = self.opts;
        let mut relay_step = match &self.relay {
            Some(addr) => {
                let (addr, password) = (addr.clone(), opts.relay_password.clone());
                RelayStep::Reserving(Box::pin(async move {
                    relay::reserve(&addr, password.as_deref(), room, Role::Sender).await
                }))
            }
            None => RelayStep::Off,
        };
        let mut lan_step = if self.lan {
            LanStep::Checking(Box::pin(lan::room_in_use(
                room,
                opts.discovery_port,
                LAN_CHECK,
            )))
        } else {
            LanStep::Off
        };
        let mut relay_error = None;
        let mut shown = false;
        let show_at = tokio::time::sleep(SHOW_WITHIN);
        tokio::pin!(show_at);
        loop {
            if matches!(relay_step, RelayStep::Off) && matches!(lan_step, LanStep::Off) {
                return Err(relay_error.unwrap_or(Error::NoTransport));
            }
            let checked = !matches!(relay_step, RelayStep::Reserving(_))
                && !matches!(lan_step, LanStep::Checking(_));
            if !shown && (checked || show_at.is_elapsed()) {
                shown = true;
                self.show(code, &relay_step, &lan_step);
            }
            tokio::select! {
                news = relay_step.next() => {
                    let via = || Via::Relay(self.relay.clone().unwrap_or_default());
                    let failed = match news {
                        RelayNews::Reserved(Ok(Reservation::Waiting(w))) => {
                            relay_step = RelayStep::Waiting(Box::pin(w.paired(None)));
                            continue;
                        }
                        RelayNews::Reserved(Ok(Reservation::Busy)) => {
                            return Ok(Attempt::Taken(Taken::Busy));
                        }
                        // Whether the peer was waiting first or joined since.
                        RelayNews::Reserved(Ok(Reservation::Paired(s)))
                        | RelayNews::Paired(Ok(s)) => {
                            if !(fixed || shown) {
                                return Ok(Attempt::Taken(Taken::Squatter));
                            }
                            return Ok(Attempt::Connected(s, via()));
                        }
                        RelayNews::Reserved(Err(e)) | RelayNews::Paired(Err(e)) => e,
                    };
                    relay_step = RelayStep::Off;
                    self.relay = None;
                    if !matches!(lan_step, LanStep::Off) {
                        self.events.emit(Event::Warning {
                            message: format!("{failed}; still waiting on the local network"),
                        });
                    }
                    relay_error = Some(failed);
                }
                news = lan_step.next() => match news {
                    LanNews::Checked { in_use: true } => return Ok(Attempt::Taken(Taken::Busy)),
                    LanNews::Checked { in_use: false } => {
                        lan_step = match lan::Beacon::start(room, opts.discovery_port).await {
                            Ok(b) => LanStep::Listening(
                                b.port(),
                                Box::pin(async move { b.knock().await }),
                            ),
                            Err(e) => {
                                self.lan = false;
                                self.events.emit(Event::Warning {
                                    message: format!("local network mode unavailable: {e}"),
                                });
                                LanStep::Off
                            }
                        };
                    }
                    LanNews::Knock(r) => {
                        let (mut s, peer) = r?;
                        // Turned away before its hello is answered.
                        if !(fixed || shown) {
                            return Ok(Attempt::Taken(Taken::Squatter));
                        }
                        lan::admit(&mut s).await?;
                        return Ok(Attempt::Connected(s, Via::Lan(peer.to_string())));
                    }
                },
                _ = &mut show_at, if !shown => {}
            }
        }
    }

    fn show(&mut self, code: &Code, relay: &RelayStep, lan: &LanStep) {
        self.events.emit(Event::Code {
            code: code.to_string(),
            display: code.grouped(),
            changed: self.shown,
        });
        self.shown = true;
        self.events.emit(Event::Waiting {
            relay: self
                .relay
                .clone()
                .filter(|_| !matches!(relay, RelayStep::Off)),
            lan_port: match lan {
                LanStep::Listening(port, _) => Some(*port),
                _ => None,
            },
        });
    }
}

pub(crate) async fn receiver_connect(
    opts: &Options,
    code: &Code,
    events: &dyn EventSink,
) -> Result<(TcpStream, Via)> {
    let room = code.room();
    let relay = opts.relay_addr();
    if !opts.lan && relay.is_none() {
        return Err(Error::NoTransport);
    }
    events.emit(Event::Searching);
    if opts.lan {
        match lan::find(room, opts.discovery_port, opts.lan_search).await {
            Ok(Some(lan::Found::Sender(s, addr))) => return Ok((s, Via::Lan(addr.to_string()))),
            Ok(Some(lan::Found::Several)) => return Err(Error::Ambiguous(code.prefix().into())),
            Ok(None) => {}
            Err(e) => events.emit(Event::Warning {
                message: format!("local network search failed: {e}"),
            }),
        }
    }
    let Some(addr) = relay else {
        return Err(Error::NoPeer);
    };
    let s = relay::join(
        &addr,
        opts.relay_password.as_deref(),
        room,
        Role::Receiver,
        Some(opts.peer_timeout),
    )
    .await?;
    Ok((s, Via::Relay(addr)))
}
