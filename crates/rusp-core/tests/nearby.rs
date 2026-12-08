//! Nearby devices on one machine: finding each other, the handshake and check
//! number, who gets asked, busy devices, time limits, and remembering.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusp_core::events::NoEvents;
use rusp_core::identity::key_id;
use rusp_core::nearby::presence::{Announce, Flags, Kind, Probe};
use rusp_core::nearby::{
    Device, Limits, NearbyConfig, NearbyMode, NearbyService, RECEIVE_PREFIX, Requests, SimpleSlot,
    Slot, Target,
};
use rusp_core::transfer::{Decision, Incoming, Source};
use rusp_core::{
    Error, Event, EventSink, Options, PeerView, Platform, ReceiveOptions, SendRequest, Trust,
};
use tempfile::TempDir;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

/// Each test gets presence ports of its own, so tests can run in parallel.
fn port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(39_700);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

struct Node {
    svc: NearbyService,
    requests: Requests,
    slot: Arc<SimpleSlot>,
    _dir: TempDir,
}

fn node(name: &str, port: u16, tweak: impl FnOnce(&mut NearbyConfig)) -> Node {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NearbyConfig::new(dir.path(), name, Platform::Linux);
    cfg.presence_port = port;
    cfg.loopback = true;
    cfg.limits = Limits {
        cooldown: Duration::ZERO,
        mute: Duration::ZERO,
        ..Limits::default()
    };
    tweak(&mut cfg);
    let slot = Arc::new(SimpleSlot::default());
    let (svc, requests) = NearbyService::start(cfg, slot.clone()).unwrap();
    Node {
        svc,
        requests,
        slot,
        _dir: dir,
    }
}

/// A visible node on a port of its own.
fn visible(name: &str, tweak: impl FnOnce(&mut NearbyConfig)) -> Node {
    let n = node(name, port(), tweak);
    n.svc.set_visible(true).unwrap();
    n
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// `to` as `from`'s list shows it, asked for directly on loopback.
async fn find(from: &Node, to: &Node) -> Device {
    let scan = from.svc.scan();
    let name = to.svc.name();
    timeout(Duration::from_secs(5), async {
        loop {
            scan.probe(loopback(to.svc.presence_port()));
            sleep(Duration::from_millis(150)).await;
            if let Some(d) = scan.devices().into_iter().find(|d| d.name == name) {
                return d;
            }
        }
    })
    .await
    .expect("the device shows up")
}

fn text(t: &str) -> SendRequest {
    SendRequest {
        text: Some(t.into()),
        ..Default::default()
    }
}

/// A shared default [`Options`] with no direct-link provider, borrowable for
/// the whole test.
fn opts() -> &'static Options {
    static O: std::sync::OnceLock<Options> = std::sync::OnceLock::new();
    O.get_or_init(Options::default)
}

fn ropts(dir: &TempDir) -> ReceiveOptions {
    ReceiveOptions {
        out_dir: dir.path().into(),
        overwrite: false,
    }
}

#[derive(Default, Clone)]
struct Recorder(Arc<Mutex<Vec<Event>>>);

impl EventSink for Recorder {
    fn emit(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }
}

impl Recorder {
    fn peer(&self) -> Option<PeerView> {
        self.0.lock().unwrap().iter().find_map(|e| match e {
            Event::Peer(p) => Some(p.clone()),
            _ => None,
        })
    }

    fn cancelled(&self) -> bool {
        self.0
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, Event::Cancelled))
    }
}

const LONG: Duration = Duration::from_secs(20);
/// For moving a few MiB. A debug build encrypts at only a few MB/s, so on a
/// busy machine that alone can take longer than [`LONG`].
const SLOW: Duration = Duration::from_secs(60);

#[tokio::test(flavor = "multi_thread")]
async fn two_services_find_each_other_and_never_themselves() {
    let shared_port = port();
    let a = node("Alice's PC", shared_port, |_| {});
    let b = node("Bob's Phone", shared_port, |_| {});
    a.svc.set_visible(true).unwrap();
    b.svc.set_visible(true).unwrap();
    let (mut sa, mut sb) = (a.svc.scan(), b.svc.scan());
    let names = |s: &rusp_core::nearby::Scan| -> Vec<String> {
        s.devices().into_iter().map(|d| d.name).collect()
    };
    timeout(Duration::from_secs(8), async {
        while names(&sa) != ["Bob's Phone"] || names(&sb) != ["Alice's PC"] {
            assert!(!names(&sa).contains(&"Alice's PC".to_string()));
            assert!(!names(&sb).contains(&"Bob's Phone".to_string()));
            tokio::select! {
                _ = sa.changed() => {}
                _ = sb.changed() => {}
            }
        }
    })
    .await
    .expect("both find each other by broadcast");
    let bob = &sa.devices()[0];
    assert_eq!(bob.platform, Platform::Linux);
    assert!(!bob.remembered && !bob.busy);

    // Going away says bye, and the list drops it without waiting.
    b.svc.set_visible(false).unwrap();
    timeout(Duration::from_secs(3), async {
        while !sa.devices().is_empty() {
            sa.changed().await;
        }
    })
    .await
    .expect("bye removes the device");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_heard_from_once_expires() {
    let a = node("Alice's PC", port(), |c| {
        c.limits.expire = Duration::from_millis(800)
    });
    let fake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let fake_port = fake.local_addr().unwrap().port();
    let answer_once = tokio::spawn(async move {
        let mut buf = [0u8; 600];
        let (n, from) = fake.recv_from(&mut buf).await.unwrap();
        let probe = Probe::parse(&buf[..n]).expect("a probe");
        let reply = Announce {
            kind: Kind::Reply,
            nonce: probe.nonce,
            instance: [7; 16],
            tcp_port: 1,
            platform: Platform::Android,
            flags: Flags::default(),
            key_id: [9; 8],
            name: "Phone\u{202e}\n".into(),
        };
        fake.send_to(&reply.encode(), from).await.unwrap();
        fake
    });
    let mut scan = a.svc.scan();
    scan.probe(loopback(fake_port));
    let found = timeout(Duration::from_secs(3), scan.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.len(), 1);
    // Names are cleaned up before anyone sees them.
    assert_eq!(found[0].name, "Phone");
    assert_eq!(found[0].platform, Platform::Android);
    let _silent = answer_once.await.unwrap();
    let start = std::time::Instant::now();
    let gone = timeout(Duration::from_secs(3), scan.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(gone.is_empty());
    assert!(
        start.elapsed() >= Duration::from_millis(400),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sending_shows_the_same_check_number_on_both_sides() {
    let a = node("Alice's PC", port(), |_| {});
    let mut b = visible("Bob's Phone", |_| {});
    let dst = tempfile::tempdir().unwrap();
    let bob = find(&a, &b).await;
    assert_eq!(bob.platform, Platform::Linux);

    let events = Recorder::default();
    let sending = a.svc.send_to(&bob, text("hello, Bob"), opts(), &events);
    let receiving = async {
        let request = b.requests.next().await.unwrap();
        let shown = request.peer().clone();
        let asked = Arc::new(Mutex::new(None));
        let asked2 = asked.clone();
        let got = request
            .receive(
                &ropts(&dst),
                opts(),
                &NoEvents,
                move |incoming: Incoming| async move {
                    *asked2.lock().unwrap() = incoming.peer;
                    true
                },
            )
            .await;
        (shown, asked.lock().unwrap().clone(), got)
    };
    let (met, (shown, asked, got)) = timeout(LONG, async { tokio::join!(sending, receiving) })
        .await
        .unwrap();
    let met = met.unwrap();
    assert_eq!(got.unwrap().text.as_deref(), Some("hello, Bob"));

    // Each side sees the other by its proven name, as a new device.
    assert_eq!(shown.name, "Alice's PC");
    assert_eq!(shown.trust, Trust::New);
    assert_eq!(met.peer.name, "Bob's Phone");
    assert_eq!(met.peer.trust, Trust::New);
    assert_eq!(asked.as_ref(), Some(&shown));
    let sender_saw = events.peer().unwrap();
    assert_eq!(sender_saw, met.peer);
    let (s, r) = (sender_saw.check.unwrap(), shown.check.unwrap());
    assert_eq!(s, r);
    assert_eq!(s.len(), 7);
}

#[tokio::test(flavor = "multi_thread")]
async fn remembering_pins_only_when_ticked_and_only_once_finished() {
    let a = node("Alice's PC", port(), |_| {});
    let mut b = visible("Bob's Phone", |_| {});
    let dst = tempfile::tempdir().unwrap();
    let bob = find(&a, &b).await;
    let alice_key = *a.svc.identity().public();

    // Accepted without ticking Remember: nothing is pinned.
    let send = a.svc.send_to(&bob, text("one"), opts(), &NoEvents);
    let recv = async {
        let r = b.requests.next().await.unwrap();
        r.receive(&ropts(&dst), opts(), &NoEvents, |_| async { true })
            .await
    };
    let (met, got) = tokio::join!(send, recv);
    got.unwrap();
    assert!(b.svc.known().is_empty());
    assert!(a.svc.known().is_empty());

    // Ticked, but the transfer fails before it finishes: still nothing.
    let mut broken = SendRequest::default();
    broken
        .add_file(
            "gone.bin",
            10,
            Source::opener(|| Err(std::io::Error::other("unplugged"))),
        )
        .unwrap();
    let send = a.svc.send_to(&bob, broken, opts(), &NoEvents);
    let recv = async {
        let r = b.requests.next().await.unwrap();
        r.receive(&ropts(&dst), opts(), &NoEvents, |_| async {
            Decision {
                accept: true,
                remember: true,
                block: false,
            }
        })
        .await
    };
    let (sent, got) = tokio::join!(send, recv);
    assert!(sent.is_err() && got.is_err());
    assert!(b.svc.known().is_empty());

    // Ticked and finished: pinned, on the receiver's side only.
    let send = a.svc.send_to(&bob, text("three"), opts(), &NoEvents);
    let recv = async {
        let r = b.requests.next().await.unwrap();
        r.receive(&ropts(&dst), opts(), &NoEvents, |_| async {
            Decision {
                accept: true,
                remember: true,
                block: false,
            }
        })
        .await
    };
    let (met3, got) = tokio::join!(send, recv);
    got.unwrap();
    let known = b.svc.known();
    assert_eq!(known.len(), 1);
    assert!(known[0].remembered);
    assert_eq!(known[0].name, "Alice's PC");
    assert_eq!(known[0].public_key(), Some(alice_key));
    assert!(a.svc.known().is_empty());

    // The sender remembers when its user says so.
    assert!(a.svc.remember(&met3.unwrap()).unwrap());
    assert_eq!(a.svc.known().len(), 1);
    drop(met);

    // Next time both know each other: no check number, a ✓ in the list.
    let bob = find(&a, &b).await;
    assert!(bob.remembered);
    let events = Recorder::default();
    let send = a.svc.send_to(&bob, text("four"), opts(), &events);
    let recv = async {
        let r = b.requests.next().await.unwrap();
        let peer = r.peer().clone();
        (
            peer,
            r.receive(&ropts(&dst), opts(), &NoEvents, |_| async { true })
                .await,
        )
    };
    let (sent, (peer, got)) = tokio::join!(send, recv);
    sent.unwrap();
    got.unwrap();
    assert_eq!(peer.trust, Trust::Remembered);
    assert_eq!(peer.check, None);
    let sender_saw = events.peer().unwrap();
    assert_eq!(sender_saw.trust, Trust::Remembered);
    assert_eq!(sender_saw.check, None);
}

/// What each side shows when `a` sends to `b`: `a`'s view of `b`, `b`'s
/// view of `a`, and whether `b`'s user was asked.
async fn views(a: &Node, b: &mut Node, bob: &Device) -> (PeerView, PeerView, bool) {
    let dst = tempfile::tempdir().unwrap();
    let events = Recorder::default();
    let send = a.svc.send_to(bob, text("hi"), opts(), &events);
    let recv = async {
        let r = b.requests.next().await.unwrap();
        let peer = r.peer().clone();
        let asked = AtomicBool::new(false);
        r.receive(&ropts(&dst), opts(), &NoEvents, |_| async {
            asked.store(true, Ordering::Relaxed);
            true
        })
        .await
        .unwrap();
        (peer, asked.into_inner())
    };
    let (met, (shown, asked)) = timeout(LONG, async { tokio::join!(send, recv) })
        .await
        .unwrap();
    let met = met.unwrap();
    assert_eq!(events.peer().as_ref(), Some(&met.peer));
    (met.peer, shown, asked)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_check_number_shows_on_both_sides_until_both_remember() {
    let a = node("Alice's PC", port(), |_| {});
    let mut b = visible("Bob's Phone", |_| {});
    let bob = find(&a, &b).await;
    let alice_key = *a.svc.identity().public();
    let bob_key = *b.svc.identity().public();
    // A remembered device is also set to be accepted automatically.
    let pin = |n: &Node, key: &[u8; 32], name: &str, on: bool| {
        n.svc
            .update_known(|k| {
                k.forget(key);
                if on {
                    k.remember(key, name, Platform::Linux, None);
                    k.set_auto_accept(key, true);
                }
            })
            .unwrap();
    };
    let trust = |on| if on { Trust::Remembered } else { Trust::New };

    for (alice_pinned, bob_pinned) in [(false, false), (true, false), (false, true), (true, true)] {
        pin(&a, &bob_key, "Bob's Phone", alice_pinned);
        pin(&b, &alice_key, "Alice's PC", bob_pinned);
        let (alice_sees, bob_sees, bob_asked) = views(&a, &mut b, &bob).await;
        let case =
            format!("Alice remembers Bob: {alice_pinned}, Bob remembers Alice: {bob_pinned}");

        // Each side keeps its own trust line, and learns what the other said.
        assert_eq!(alice_sees.trust, trust(alice_pinned), "{case}");
        assert_eq!(bob_sees.trust, trust(bob_pinned), "{case}");
        assert_eq!(alice_sees.knows_you, bob_pinned, "{case}");
        assert_eq!(bob_sees.knows_you, alice_pinned, "{case}");

        // Either side not remembering the other puts the same number on both,
        // and Bob is asked, so the number stays on his screen to compare.
        if alice_pinned && bob_pinned {
            assert_eq!((alice_sees.check, bob_sees.check), (None, None), "{case}");
            assert!(!bob_asked, "{case}");
        } else {
            let number = alice_sees.check.expect(&case);
            assert_eq!(bob_sees.check.as_ref(), Some(&number), "{case}");
            assert_eq!(number.len(), 7, "{case}");
            assert!(bob_asked, "{case}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_with_another_key_is_refused() {
    let a = node("Alice's PC", port(), |_| {});
    let mut b = visible("Bob's Phone", |_| {});
    let mut bob = find(&a, &b).await;
    bob.key_id[0] ^= 1;
    let sent = timeout(LONG, a.svc.send_to(&bob, text("hi"), opts(), &NoEvents))
        .await
        .unwrap();
    assert!(matches!(sent, Err(Error::IdentityChanged)), "{sent:?}");
    assert!(
        timeout(Duration::from_millis(500), b.requests.next())
            .await
            .is_err()
    );
}

/// What `b` sees when `a` sends it a message: the request's peer, or why the
/// sender was turned away before anyone was asked.
async fn attempt(
    a: &Node,
    b: &mut Node,
    bob: &Device,
    decide: Decision,
) -> Result<PeerView, Error> {
    let dst = tempfile::tempdir().unwrap();
    let send = a.svc.send_to(bob, text("knock knock"), opts(), &NoEvents);
    let recv = async {
        let r = timeout(Duration::from_secs(3), b.requests.next())
            .await
            .ok()??;
        let peer = r.peer().clone();
        let _ = r
            .receive(
                &ropts(&dst),
                opts(),
                &NoEvents,
                move |_| async move { decide },
            )
            .await;
        Some(peer)
    };
    let (sent, seen) = timeout(LONG, async { tokio::join!(send, recv) })
        .await
        .unwrap();
    match seen {
        Some(peer) => Ok(peer),
        None => Err(sent.expect_err("refused before anyone was asked")),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn who_gets_asked() {
    let a = node("Alice's PC", port(), |_| {});
    let mut b = visible("Bob's Phone", |_| {});
    let alice = *a.svc.identity().public();
    let yes = Decision::from(true);
    // Found once: a device that only takes transfers from devices it
    // remembered isn't listed by strangers.
    let bob = find(&a, &b).await;

    // A stranger is asked about.
    assert_eq!(
        attempt(&a, &mut b, &bob, yes).await.unwrap().trust,
        Trust::New
    );

    // Another remembered device going by the same name is a warning, and
    // can't be remembered in its place.
    b.svc
        .update_known(|k| k.remember(&[42; 32], "alice's pc", Platform::Windows, None))
        .unwrap();
    let remember = Decision {
        accept: true,
        remember: true,
        block: false,
    };
    assert_eq!(
        attempt(&a, &mut b, &bob, remember).await.unwrap().trust,
        Trust::Mismatch
    );
    assert!(b.svc.known().iter().all(|d| d.public_key() != Some(alice)));
    b.svc.update_known(|k| k.forget(&[42; 32])).unwrap();

    // Only remembered devices: a stranger is turned away without a question.
    b.svc.set_mode(NearbyMode::Known).unwrap();
    let refused = attempt(&a, &mut b, &bob, yes).await.unwrap_err();
    assert!(
        matches!(&refused, Error::Declined(r) if r.contains("unknown devices")),
        "{refused:?}"
    );
    // A remembered one is asked, still with the number while it doesn't
    // remember this device back.
    b.svc
        .update_known(|k| k.remember(&alice, "Alice's PC", Platform::Linux, None))
        .unwrap();
    let peer = attempt(&a, &mut b, &bob, yes).await.unwrap();
    assert_eq!(peer.trust, Trust::Remembered);
    assert!(peer.check.is_some() && !peer.knows_you, "{peer:?}");

    // A blocked device is told the device is busy.
    b.svc.set_mode(NearbyMode::Everyone).unwrap();
    b.svc
        .update_known(|k| k.block(&alice, "Alice's PC", Platform::Linux))
        .unwrap();
    assert!(matches!(
        attempt(&a, &mut b, &bob, yes).await,
        Err(Error::Busy)
    ));

    // Blocking from the question works the same way next time.
    b.svc.update_known(|k| k.forget(&alice)).unwrap();
    let block = Decision {
        accept: false,
        remember: false,
        block: true,
    };
    assert!(attempt(&a, &mut b, &bob, block).await.is_ok());
    assert!(b.svc.known().iter().any(|d| d.blocked && !d.remembered));
    assert!(matches!(
        attempt(&a, &mut b, &bob, yes).await,
        Err(Error::Busy)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_device_says_so_and_two_at_once_get_one_question() {
    let a1 = node("Alice's PC", port(), |_| {});
    let a2 = node("Carol's Laptop", port(), |_| {});
    let b = visible("Bob's Phone", |_| {});
    let bob = find(&a1, &b).await;

    // Busy with something else.
    assert!(b.slot.try_take());
    let sent = timeout(LONG, a1.svc.send_to(&bob, text("hi"), opts(), &NoEvents))
        .await
        .unwrap();
    assert!(matches!(sent, Err(Error::Busy)), "{sent:?}");
    b.slot.free();

    // Two at once: one question, one busy answer.
    let bob2 = find(&a2, &b).await;
    let asked = Arc::new(AtomicUsize::new(0));
    let questions = asked.clone();
    let mut requests = b.requests;
    let serving = tokio::spawn(async move {
        let dst = tempfile::tempdir().unwrap();
        while let Some(r) = requests.next().await {
            let questions = questions.clone();
            let _ = r
                .receive(&ropts(&dst), opts(), &NoEvents, move |_| async move {
                    questions.fetch_add(1, Ordering::SeqCst);
                    sleep(Duration::from_millis(1500)).await;
                    false
                })
                .await;
        }
    });
    let (r1, r2) = timeout(LONG, async {
        tokio::join!(
            a1.svc.send_to(&bob, text("from Alice"), opts(), &NoEvents),
            a2.svc.send_to(&bob2, text("from Carol"), opts(), &NoEvents),
        )
    })
    .await
    .unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let busy = [&r1, &r2]
        .iter()
        .filter(|r| matches!(r, Err(Error::Busy)))
        .count();
    let declined = [&r1, &r2]
        .iter()
        .filter(|r| matches!(r, Err(Error::Declined(_))))
        .count();
    assert_eq!((busy, declined), (1, 1), "{r1:?} {r2:?}");
    serving.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unanswered_question_is_declined() {
    let a = node("Alice's PC", port(), |_| {});
    let mut b = visible("Bob's Phone", |c| {
        c.limits.prompt = Duration::from_millis(300)
    });
    let dst = tempfile::tempdir().unwrap();
    let bob = find(&a, &b).await;
    let send = a.svc.send_to(&bob, text("anyone?"), opts(), &NoEvents);
    let recv = async {
        let r = b.requests.next().await.unwrap();
        r.receive(&ropts(&dst), opts(), &NoEvents, |_| {
            std::future::pending::<bool>()
        })
        .await
    };
    let (sent, got) = timeout(LONG, async { tokio::join!(send, recv) })
        .await
        .unwrap();
    assert!(
        matches!(&got, Err(Error::Declined(r)) if r.contains("in time")),
        "{got:?}"
    );
    assert!(matches!(sent, Err(Error::Declined(_))), "{sent:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sender_that_gives_up_closes_the_question() {
    let a = node("Alice's PC", port(), |c| {
        c.limits.give_up = Duration::from_millis(400)
    });
    let mut b = visible("Bob's Phone", |_| {});
    let dst = tempfile::tempdir().unwrap();
    let bob = find(&a, &b).await;
    let events = Recorder::default();
    let send = a.svc.send_to(&bob, text("anyone?"), opts(), &NoEvents);
    let recv = async {
        let r = b.requests.next().await.unwrap();
        r.receive(&ropts(&dst), opts(), &events, |_| {
            std::future::pending::<bool>()
        })
        .await
    };
    let (sent, got) = timeout(LONG, async { tokio::join!(send, recv) })
        .await
        .unwrap();
    assert!(matches!(sent, Err(Error::NoAnswer)), "{sent:?}");
    assert!(
        matches!(&got, Err(Error::PeerCancelled(r)) if r == "nobody answered"),
        "{got:?}"
    );
    assert!(events.cancelled());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_offer_from_a_stranger_is_refused_before_asking() {
    let a = node("Alice's PC", port(), |_| {});
    let mut b = visible("Bob's Phone", |_| {});
    let dst = tempfile::tempdir().unwrap();
    let bob = find(&a, &b).await;
    let big = "x".repeat(5 << 20);

    let asked = Arc::new(AtomicUsize::new(0));
    let send = a.svc.send_to(&bob, text(&big), opts(), &NoEvents);
    let questions = asked.clone();
    let recv = async {
        let r = b.requests.next().await.unwrap();
        r.receive(&ropts(&dst), opts(), &NoEvents, move |_| async move {
            questions.fetch_add(1, Ordering::SeqCst);
            true
        })
        .await
    };
    let (sent, got) = timeout(SLOW, async { tokio::join!(send, recv) })
        .await
        .unwrap();
    assert!(sent.is_err());
    assert!(
        matches!(&got, Err(Error::Protocol(m)) if m.contains("frame length")),
        "{got:?}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0);

    // From a remembered device the same offer is fine.
    let alice = *a.svc.identity().public();
    b.svc
        .update_known(|k| k.remember(&alice, "Alice's PC", Platform::Linux, None))
        .unwrap();
    let send = a.svc.send_to(&bob, text(&big), opts(), &NoEvents);
    let recv = async {
        let r = b.requests.next().await.unwrap();
        r.receive(&ropts(&dst), opts(), &NoEvents, |_| async { true })
            .await
    };
    let (sent, got) = timeout(SLOW, async { tokio::join!(send, recv) })
        .await
        .unwrap();
    sent.unwrap();
    assert_eq!(got.unwrap().text.map(|t| t.len()), Some(big.len()));
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_outside_the_local_network_get_no_answer() {
    let a = node("Alice's PC", port(), |_| {});
    // Without the test switch, loopback is not the local network.
    let b = visible("Bob's Phone", |c| c.loopback = false);
    let scan = a.svc.scan();
    for _ in 0..5 {
        scan.probe(loopback(b.svc.presence_port()));
        sleep(Duration::from_millis(200)).await;
    }
    assert!(scan.devices().iter().all(|d| d.name != "Bob's Phone"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_stopped_listening_is_unreachable_by_name() {
    let a = node("Alice's PC", port(), |_| {});
    let b = visible("Bob's Phone", |_| {});
    let bob = find(&a, &b).await;
    b.svc.set_visible(false).unwrap();
    let sent = timeout(LONG, a.svc.send_to(&bob, text("hi"), opts(), &NoEvents))
        .await
        .unwrap();
    assert!(
        matches!(&sent, Err(Error::Unreachable(name, _)) if name == "Bob's Phone"),
        "{sent:?}"
    );
    assert_eq!(sent.unwrap_err().to_string(), "couldn't reach Bob's Phone");
}

// ---------------------------------------------------------------------------
// Sending to a device whose QR code was scanned
// ---------------------------------------------------------------------------

/// A receiving device's QR code, written by hand: `key` at `addrs`.
fn qr_for(key: &[u8; 32], addrs: &[Ipv4Addr], name: &str) -> String {
    let mut b = vec![0, 3];
    b.extend_from_slice(key);
    b.extend_from_slice(&[0; 4]);
    b.push(0);
    b.push(addrs.len() as u8);
    for a in addrs {
        b.extend_from_slice(&a.octets());
    }
    b.extend_from_slice(name.as_bytes());
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::from(RECEIVE_PREFIX);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &x in &b {
        acc = (acc << 8) | u32::from(x);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(alphabet[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(alphabet[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// `b` showing its QR code, read back.
fn qr_of(b: &Node) -> Target {
    let text = b.svc.receive_qr().expect("a QR code while visible");
    Target::decode(&text).expect("a QR code that reads back")
}

/// Send `t` from `a` to `b` by its QR code, and what `b` got.
async fn send_scanned(a: &Node, b: &mut Node, t: &Target, msg: &str) -> Option<String> {
    let dst = tempfile::tempdir().unwrap();
    let sending = a.svc.send_to_target(t, text(msg), opts(), &NoEvents);
    let receiving = async {
        let r = b.requests.next().await.unwrap();
        r.receive(&ropts(&dst), opts(), &NoEvents, |_| async { true })
            .await
    };
    let (met, got) = timeout(LONG, async { tokio::join!(sending, receiving) })
        .await
        .unwrap();
    assert_eq!(met.unwrap().peer.name, b.svc.name());
    got.unwrap().text
}

/// A node started from what another left in `dir`.
fn node_in(dir: TempDir, name: &str, port: u16) -> Node {
    let mut cfg = NearbyConfig::new(dir.path(), name, Platform::Linux);
    cfg.presence_port = port;
    cfg.loopback = true;
    cfg.limits = Limits {
        cooldown: Duration::ZERO,
        mute: Duration::ZERO,
        ..Limits::default()
    };
    let slot = Arc::new(SimpleSlot::default());
    let (svc, requests) = NearbyService::start(cfg, slot.clone()).unwrap();
    Node {
        svc,
        requests,
        slot,
        _dir: dir,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scanned_qr_code_finds_the_receiver_by_its_key() {
    let p = port();
    let a = node("Alice's Phone", p, |_| {});
    let mut b = node("Bob's PC", p, |_| {});
    b.svc.set_visible(true).unwrap();
    let bob = qr_of(&b);
    assert_eq!(bob.name(), "Bob's PC");
    assert_eq!(bob.platform(), Platform::Linux);
    assert!(!bob.has_invite());
    let got = send_scanned(&a, &mut b, &bob, "scanned").await;
    assert_eq!(got.as_deref(), Some("scanned"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_answers_for_another_key_is_refused() {
    let p = port();
    let a = node("Alice's Phone", p, |_| {});
    let mut b = visible("Bob's PC", |_| {});
    // Bob's listener, as his presence reply gives it.
    let asking = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let probe = Probe {
        nonce: [1; 16],
        instance: [2; 16],
    };
    asking
        .send_to(&probe.encode(), loopback(b.svc.presence_port()))
        .await
        .unwrap();
    let mut buf = [0u8; 600];
    let (n, _) = timeout(Duration::from_secs(5), asking.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let bob = Announce::parse(&buf[..n]).unwrap();
    // A QR code for a key Bob doesn't have, and someone answering for it
    // with Bob's listener.
    let other = [3u8; 32];
    let answering = UdpSocket::bind((Ipv4Addr::LOCALHOST, p)).await.unwrap();
    let impostor = tokio::spawn(async move {
        let mut buf = [0u8; 600];
        loop {
            let (n, from) = answering.recv_from(&mut buf).await.unwrap();
            if let Some(probe) = Probe::parse(&buf[..n]) {
                let reply = Announce {
                    kind: Kind::Reply,
                    nonce: probe.nonce,
                    key_id: key_id(&other),
                    ..bob.clone()
                };
                let _ = answering.send_to(&reply.encode(), from).await;
            }
        }
    });
    let t = Target::decode(&qr_for(&other, &[Ipv4Addr::LOCALHOST], "Bob's PC")).unwrap();
    let sent = timeout(
        LONG,
        a.svc.send_to_target(&t, text("hi"), opts(), &NoEvents),
    )
    .await
    .unwrap();
    impostor.abort();
    assert!(matches!(sent, Err(Error::IdentityChanged)), "{sent:?}");
    assert!(
        timeout(Duration::from_millis(500), b.requests.next())
            .await
            .is_err(),
        "Bob is never asked"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_can_not_send_to_its_own_qr_code() {
    let a = visible("Alice's PC", |_| {});
    let own = qr_of(&a);
    assert!(a.svc.describe(&own).own);
    let sent = a
        .svc
        .send_to_target(&own, text("me"), opts(), &NoEvents)
        .await;
    assert!(
        matches!(&sent, Err(Error::Input(m)) if m == "That's this device's own QR code."),
        "{sent:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_qr_code_shows_only_while_everyone_may_send() {
    let a = node("Alice's PC", port(), |_| {});
    assert_eq!(a.svc.receive_qr(), None, "hidden");
    a.svc.set_visible(true).unwrap();
    let qr = a.svc.receive_qr().unwrap();
    assert!(qr.starts_with("RUSPR1:"), "{qr}");
    assert_eq!(
        a.svc.receive_qr(),
        Some(qr),
        "the same while nothing changed"
    );
    assert!(!a.svc.can_offer_network(), "no direct links here");
    a.svc.set_mode(NearbyMode::Known).unwrap();
    assert_eq!(a.svc.receive_qr(), None, "only remembered devices may send");
    a.svc.set_mode(NearbyMode::Off).unwrap();
    assert_eq!(a.svc.receive_qr(), None, "nobody may send");
    a.svc.set_mode(NearbyMode::Everyone).unwrap();
    a.svc.set_name("Alice's Laptop");
    assert_eq!(qr_of(&a).name(), "Alice's Laptop");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scanned_device_is_described_as_this_device_knows_it() {
    let a = node("Alice's Phone", port(), |_| {});
    let b = visible("Bob's PC", |_| {});
    let bob = qr_of(&b);
    let seen = a.svc.describe(&bob);
    assert_eq!(seen.name, "Bob's PC");
    assert_eq!(seen.platform, Platform::Linux);
    assert_eq!(seen.trust, Trust::New);
    assert!(!seen.own);

    // Another device remembered under the same name.
    let other = [3u8; 32];
    a.svc
        .update_known(|k| k.remember(&other, "Bob's PC", Platform::Linux, None))
        .unwrap();
    assert_eq!(a.svc.describe(&bob).trust, Trust::Mismatch);

    a.svc.update_known(|k| k.forget(&other)).unwrap();
    let key = *b.svc.identity().public();
    a.svc
        .update_known(|k| k.remember(&key, "Bob's PC", Platform::Linux, None))
        .unwrap();
    a.svc.update_known(|k| k.rename(&key, "Bob")).unwrap();
    let seen = a.svc.describe(&bob);
    assert_eq!(seen.trust, Trust::Remembered);
    assert_eq!(seen.name, "Bob", "the name it was given here");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_qr_code_still_works_after_the_receiver_restarts() {
    let p = port();
    let a = node("Alice's Phone", p, |_| {});
    let b = node("Bob's PC", p, |_| {});
    b.svc.set_visible(true).unwrap();
    let old = qr_of(&b);

    // Bob's Rusp starts again: the same key, a new instance and listener.
    let Node {
        svc,
        requests,
        _dir: dir,
        ..
    } = b;
    drop((svc, requests));
    sleep(Duration::from_millis(300)).await;
    let mut b = node_in(dir, "Bob's PC", p);
    b.svc.set_visible(true).unwrap();
    assert_ne!(qr_of(&b), old, "a new tag");

    let got = send_scanned(&a, &mut b, &old, "after a restart").await;
    assert_eq!(got.as_deref(), Some("after a restart"));
}
