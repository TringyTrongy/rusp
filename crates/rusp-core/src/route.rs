//! The route indicator of a transfer screen: which link the data takes, how
//! fast it moves, and what became of any direct link. Kept from the
//! transfer's events, so the app, the terminal UI and the CLI say the same.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::events::{DirectStage, Event, Via};

/// How far back the live rate looks.
const RATE_WINDOW: Duration = Duration::from_secs(3);

/// What the indicator shows, for styling it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    Lan,
    Relay,
    /// A direct link is being set up while data still takes the original route.
    SettingUp,
    Direct,
    /// On the original route again, after a direct link failed, was slower
    /// or was declined.
    Back,
}

/// One attempt at a direct link, for a details list. Never holds credentials.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Attempt {
    /// How far it got, like "Joining the network", or "Used" once data
    /// moved over it.
    pub step: String,
    /// Why it ended, if it did.
    pub reason: Option<String>,
    /// The band it ran on, like "5 GHz", once it was up.
    pub band: Option<String>,
    /// Bytes per second over it while it was used.
    pub rate: Option<f64>,
}

/// A transfer's route, from its events.
#[derive(Debug, Clone, Default)]
pub struct Route {
    original: Option<Via>,
    via: Option<Via>,
    setting_up: bool,
    /// An attempt ended and the data is back on the original route.
    back: bool,
    attempts: Vec<Attempt>,
    /// The last attempt is still under way.
    open: bool,
    done: u64,
    samples: VecDeque<(Instant, u64)>,
    /// When the data moved onto the direct link, and how much was done then.
    since: Option<(Instant, u64)>,
}

impl Route {
    pub fn on_event(&mut self, ev: &Event) {
        self.on_event_at(ev, Instant::now());
    }

    fn on_event_at(&mut self, ev: &Event, now: Instant) {
        match ev {
            Event::Connected { via } => {
                self.original = Some(via.clone());
                self.via = Some(via.clone());
            }
            Event::Progress { done, .. } => {
                self.done = *done;
                self.samples.push_back((now, *done));
                while self
                    .samples
                    .front()
                    .is_some_and(|(t, _)| now.duration_since(*t) > RATE_WINDOW)
                {
                    self.samples.pop_front();
                }
            }
            Event::DirectConsent { .. } => self.step(DirectStage::Asking),
            Event::Direct { stage, reason, .. } => match stage {
                DirectStage::Switched => {
                    self.setting_up = false;
                    self.back = false;
                    if let Some(a) = self.current() {
                        a.step = "Used".into();
                    }
                }
                DirectStage::SwitchedBack => {
                    self.leave_direct(now);
                    self.back = true;
                    self.open = false;
                    if let Some(a) = self.attempts.last_mut() {
                        a.reason = reason.clone();
                    }
                }
                DirectStage::Failed => {
                    // Without an attempt under way there was nothing to set up.
                    if !self.open {
                        self.attempts.push(Attempt {
                            step: "Planning".into(),
                            reason: reason.clone(),
                            band: None,
                            rate: None,
                        });
                    } else if let Some(a) = self.attempts.last_mut() {
                        a.reason = reason.clone();
                    }
                    self.back |= self.setting_up;
                    self.setting_up = false;
                    self.open = false;
                }
                step => self.step(*step),
            },
            Event::LinkChanged { via } => {
                self.samples.clear();
                match via {
                    Via::Direct { band, .. } => {
                        self.since = Some((now, self.done));
                        if let Some(a) = self.current() {
                            a.band = Some(band.clone());
                        }
                    }
                    _ => self.leave_direct(now),
                }
                self.via = Some(via.clone());
            }
            Event::Finished => {
                self.leave_direct(now);
                // Nothing moves any more.
                self.samples.clear();
            }
            _ => {}
        }
    }

    /// An attempt reached `stage`, starting a new one if none is under way.
    fn step(&mut self, stage: DirectStage) {
        self.setting_up = true;
        if !self.open {
            self.open = true;
            self.attempts.push(Attempt {
                step: String::new(),
                reason: None,
                band: None,
                rate: None,
            });
        }
        let step = match stage {
            DirectStage::Asking => "Waiting for an answer",
            DirectStage::Permission => "Asking for permission",
            DirectStage::Hosting => "Starting the network",
            DirectStage::Joining => "Joining the network",
            DirectStage::Connecting => "Connecting",
            _ => "Planning",
        };
        if let Some(a) = self.current() {
            a.step = step.into();
        }
    }

    fn current(&mut self) -> Option<&mut Attempt> {
        self.attempts.last_mut().filter(|_| self.open)
    }

    /// Note how fast the direct link went, if data was on it.
    fn leave_direct(&mut self, now: Instant) {
        let Some((t0, b0)) = self.since.take() else {
            return;
        };
        let secs = now.duration_since(t0).as_secs_f64();
        if let Some(a) = self.attempts.last_mut()
            && secs > 0.0
        {
            a.rate = Some(self.done.saturating_sub(b0) as f64 / secs);
        }
    }

    /// What the indicator shows; `None` until the two sides are connected.
    pub fn kind(&self) -> Option<RouteKind> {
        Some(match self.via.as_ref()? {
            Via::Direct { .. } => RouteKind::Direct,
            _ if self.setting_up => RouteKind::SettingUp,
            _ if self.back => RouteKind::Back,
            Via::Lan(_) => RouteKind::Lan,
            Via::Relay(_) => RouteKind::Relay,
        })
    }

    /// "Local network · 6 MB/s", "Setting up direct link…", "Direct link ·
    /// 5 GHz · 80 MB/s", "Relay · 2 MB/s" or "Back on local network · 6 MB/s".
    pub fn label(&self) -> Option<String> {
        let kind = self.kind()?;
        let place = |via: &Via| match via {
            Via::Lan(_) => "local network",
            Via::Relay(_) => "relay",
            Via::Direct { .. } => "direct link",
        };
        let mut text = match (kind, self.via.as_ref()?) {
            (RouteKind::SettingUp, _) => return Some("Setting up direct link…".into()),
            (RouteKind::Direct, Via::Direct { band, .. }) => format!("Direct link · {band}"),
            (RouteKind::Back, via) => format!("Back on {}", place(via)),
            (_, Via::Relay(_)) => "Relay".into(),
            _ => "Local network".into(),
        };
        if let Some(rate) = self.rate() {
            text.push_str(" · ");
            text.push_str(&format_rate(rate));
        }
        Some(text)
    }

    /// Where the data goes, by address: "Local network · 192.168.0.14:52696",
    /// "Relay · relay.example.com:9009" or "Direct link · 192.168.137.1",
    /// the other device on the direct network.
    pub fn address(&self) -> Option<String> {
        Some(match self.via.as_ref()? {
            Via::Lan(addr) => format!("Local network · {addr}"),
            Via::Relay(relay) => format!("Relay · {relay}"),
            Via::Direct { addr, .. } => format!("Direct link · {addr}"),
        })
    }

    /// Bytes per second over the last few seconds, on the route in use.
    pub fn rate(&self) -> Option<f64> {
        let (t0, b0) = self.samples.front()?;
        let (t1, b1) = self.samples.back()?;
        let dt = t1.duration_since(*t0).as_secs_f64();
        (dt > 0.3).then(|| b1.saturating_sub(*b0) as f64 / dt)
    }

    /// Every attempt at a direct link so far, oldest first.
    pub fn attempts(&self) -> &[Attempt] {
        &self.attempts
    }

    /// Why the data is back on the original route, if it is.
    pub fn reason(&self) -> Option<&str> {
        if self.kind() != Some(RouteKind::Back) {
            return None;
        }
        self.attempts.last()?.reason.as_deref()
    }
}

/// "80 MB/s", "4.4 MB/s", "6 MB/s" or "350 kB/s".
pub fn format_rate(bytes_per_sec: f64) -> String {
    match bytes_per_sec {
        r if r >= 9.95e6 => format!("{:.0} MB/s", r / 1e6),
        r if r >= 1e6 => {
            let mb = format!("{:.1}", r / 1e6);
            format!("{} MB/s", mb.strip_suffix(".0").unwrap_or(&mb))
        }
        r if r >= 1e3 => format!("{:.0} kB/s", r / 1e3),
        r => format!("{r:.0} B/s"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct(stage: DirectStage, reason: Option<&str>) -> Event {
        Event::Direct {
            stage,
            detail: String::new(),
            reason: reason.map(Into::into),
        }
    }

    fn on_direct(band: &str) -> Event {
        Event::LinkChanged {
            via: Via::Direct {
                band: band.into(),
                addr: "192.168.137.1".into(),
            },
        }
    }

    fn progress(done: u64) -> Event {
        Event::Progress {
            index: 0,
            file_done: done,
            file_size: 1 << 40,
            done,
            total: 1 << 40,
        }
    }

    #[test]
    fn the_route_follows_a_direct_link_and_back() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut r = Route::default();
        assert_eq!(r.label(), None);
        r.on_event_at(
            &Event::Connected {
                via: Via::Lan("10.0.0.2:9009".into()),
            },
            at(0),
        );
        r.on_event_at(&progress(0), at(0));
        r.on_event_at(&progress(6_000_000), at(1000));
        assert_eq!(r.label().as_deref(), Some("Local network · 6 MB/s"));
        assert_eq!(r.kind(), Some(RouteKind::Lan));
        assert_eq!(
            r.address().as_deref(),
            Some("Local network · 10.0.0.2:9009")
        );

        r.on_event_at(&direct(DirectStage::Planning, None), at(1100));
        r.on_event_at(&direct(DirectStage::Joining, None), at(1200));
        assert_eq!(r.label().as_deref(), Some("Setting up direct link…"));
        assert_eq!(
            r.address().as_deref(),
            Some("Local network · 10.0.0.2:9009")
        );
        r.on_event_at(&on_direct("5 GHz"), at(2000));
        r.on_event_at(&direct(DirectStage::Switched, None), at(2000));
        r.on_event_at(&progress(86_000_000), at(3000));
        r.on_event_at(&progress(166_000_000), at(4000));
        assert_eq!(r.kind(), Some(RouteKind::Direct));
        assert_eq!(r.label().as_deref(), Some("Direct link · 5 GHz · 80 MB/s"));
        assert_eq!(r.address().as_deref(), Some("Direct link · 192.168.137.1"));
        assert_eq!(r.attempts()[0].step, "Used");

        r.on_event_at(
            &Event::LinkChanged {
                via: Via::Lan("10.0.0.2:9009".into()),
            },
            at(4000),
        );
        r.on_event_at(
            &direct(DirectStage::SwitchedBack, Some("the direct link stopped")),
            at(4000),
        );
        assert_eq!(r.kind(), Some(RouteKind::Back));
        assert_eq!(r.label().as_deref(), Some("Back on local network"));
        assert_eq!(
            r.address().as_deref(),
            Some("Local network · 10.0.0.2:9009")
        );
        assert_eq!(r.reason(), Some("the direct link stopped"));
        let a = &r.attempts()[0];
        assert_eq!(a.band.as_deref(), Some("5 GHz"));
        assert_eq!(a.rate.map(|r| r.round()), Some(80e6));
    }

    #[test]
    fn a_failed_or_impossible_link_is_listed_with_its_reason() {
        let mut r = Route::default();
        r.on_event(&Event::Connected {
            via: Via::Relay("relay.example.com:9009".into()),
        });
        r.on_event(&direct(
            DirectStage::Failed,
            Some("the two devices have no direct link in common"),
        ));
        // Nothing was set up, so nothing to come back from.
        assert_eq!(r.label().as_deref(), Some("Relay"));
        assert_eq!(
            r.address().as_deref(),
            Some("Relay · relay.example.com:9009")
        );
        assert_eq!(r.attempts()[0].step, "Planning");

        r.on_event(&direct(DirectStage::Planning, None));
        r.on_event(&direct(DirectStage::Asking, None));
        r.on_event(&direct(DirectStage::Failed, Some("you chose Not now")));
        assert_eq!(r.label().as_deref(), Some("Back on relay"));
        assert_eq!(r.attempts().len(), 2);
        assert_eq!(r.attempts()[1].step, "Waiting for an answer");
        assert_eq!(r.reason(), Some("you chose Not now"));
    }

    #[test]
    fn rates_read_like_the_measurements() {
        assert_eq!(format_rate(80.7e6), "81 MB/s");
        assert_eq!(format_rate(4.4e6), "4.4 MB/s");
        assert_eq!(format_rate(6.02e6), "6 MB/s");
        assert_eq!(format_rate(400e3), "400 kB/s");
        assert_eq!(format_rate(12.0), "12 B/s");
    }
}
