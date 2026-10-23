//! Six-digit codes: reserving before showing, one guess per code, squatters,
//! busy rooms, two senders nearby, and the relay's per-address limits.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusp_core::code::RoomId;
use rusp_core::crypto::Role;
use rusp_core::relay::{Relay, RelayConfig, Reservation, reserve};
use rusp_core::{
    Code, CodeStyle, Error, Event, EventSink, Options, ReceiveOptions, SendRequest,
    events::NoEvents,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

async fn start_relay(cfg: RelayConfig) -> String {
    let relay = Relay::bind(&["127.0.0.1:0".to_string()], cfg)
        .await
        .unwrap();
    let addr = relay.local_addrs()[0].to_string();
    tokio::spawn(relay.run());
    addr
}

/// A relay with no per-address limits, for tests that fill many rooms.
fn unlimited() -> RelayConfig {
    RelayConfig {
        max_waiting_per_ip: 0,
        joins_per_minute: 0,
        ..Default::default()
    }
}

fn relay_opts(addr: &str) -> Options {
    Options {
        relay: Some(addr.into()),
        lan: false,
        peer_timeout: Duration::from_secs(10),
        ..Options::default()
    }
}

/// Each LAN test gets its own discovery port so tests can run in parallel.
fn lan_opts() -> Options {
    static NEXT: AtomicU16 = AtomicU16::new(39_300);
    Options {
        relay: None,
        lan: true,
        discovery_port: NEXT.fetch_add(1, Ordering::Relaxed),
        lan_search: Duration::from_secs(3),
        ..Options::default()
    }
}

fn text(t: &str) -> SendRequest {
    SendRequest {
        text: Some(t.into()),
        ..Default::default()
    }
}

fn ropts(dir: &std::path::Path) -> ReceiveOptions {
    ReceiveOptions {
        out_dir: dir.into(),
        overwrite: false,
    }
}

fn room_of(prefix: u32) -> RoomId {
    Code::parse(&format!("{prefix:02}0000")).unwrap().room()
}

#[derive(Default, Clone)]
struct Recorder(Arc<Mutex<Vec<Event>>>);

impl EventSink for Recorder {
    fn emit(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }
}

impl Recorder {
    fn codes(&self) -> usize {
        let events = self.0.lock().unwrap();
        events
            .iter()
            .filter(|e| matches!(e, Event::Code { .. }))
            .count()
    }

    fn warnings(&self) -> Vec<String> {
        let events = self.0.lock().unwrap();
        events
            .iter()
            .filter_map(|e| match e {
                Event::Warning { message } => Some(message.clone()),
                _ => None,
            })
            .collect()
    }
}

/// An event sink that passes on each code shown, and whether it replaced one.
fn code_events() -> (
    impl EventSink + 'static,
    mpsc::UnboundedReceiver<(Code, bool)>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let sink = move |e: Event| {
        if let Event::Code { code, changed, .. } = e {
            let _ = tx.send((Code::parse(&code).unwrap(), changed));
        }
    };
    (sink, rx)
}

async fn next_code(rx: &mut mpsc::UnboundedReceiver<(Code, bool)>) -> (Code, bool) {
    timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("a code is shown")
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn new_codes_work_on_the_lan_and_the_relay() {
    let relay = start_relay(RelayConfig::default()).await;
    for (opts, style) in [
        (lan_opts(), CodeStyle::Digits),
        (relay_opts(&relay), CodeStyle::Digits),
        (relay_opts(&relay), CodeStyle::Words(2)),
    ] {
        let dst = tempfile::tempdir().unwrap();
        let (events, mut codes) = code_events();
        let sender = tokio::spawn({
            let opts = opts.clone();
            async move { rusp_core::send_with_new_code(&opts, style, text("hi"), &events).await }
        });
        let (code, changed) = next_code(&mut codes).await;
        assert!(!changed);
        assert_eq!(code.is_numeric(), style == CodeStyle::Digits);
        let r = rusp_core::receive(&opts, &code, &ropts(dst.path()), &NoEvents, |_| async {
            true
        })
        .await
        .unwrap();
        assert_eq!(r.text.as_deref(), Some("hi"));
        assert_eq!(
            matches!(r.via, rusp_core::Via::Lan(_)),
            opts.lan,
            "{:?}",
            r.via
        );
        sender.await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_guess_per_code() {
    let relay = start_relay(RelayConfig::default()).await;
    // Both ways at once: the guess comes over the LAN, the retry also tries the relay.
    let opts = Options {
        relay: Some(relay),
        lan_search: Duration::from_secs(1),
        peer_timeout: Duration::from_secs(2),
        ..lan_opts()
    };
    let dst = tempfile::tempdir().unwrap();
    let (events, mut codes) = code_events();
    let sender = tokio::spawn({
        let opts = opts.clone();
        async move {
            rusp_core::send_with_new_code(&opts, CodeStyle::Digits, text("secret"), &events).await
        }
    });
    let (code, _) = next_code(&mut codes).await;

    // Same room, wrong last four digits.
    let last: u32 = code.compact()[2..].parse().unwrap();
    let wrong = Code::parse(&format!("{}{:04}", code.prefix(), (last + 1) % 10_000)).unwrap();
    assert_eq!(wrong.room(), code.room());
    let r = rusp_core::receive(&opts, &wrong, &ropts(dst.path()), &NoEvents, |_| async {
        true
    })
    .await;
    let r = r.unwrap_err();
    assert!(matches!(r, Error::WrongCode(Role::Receiver)), "{r:?}");
    assert_eq!(r.to_string(), "that code didn't match. Ask for a new code");
    let s = sender.await.unwrap().unwrap_err();
    assert!(matches!(s, Error::WrongCode(Role::Sender)), "{s:?}");
    assert_eq!(
        s.to_string(),
        "someone entered a wrong code, so this code stopped working. Send again for a new code"
    );

    // The code is spent: with the right digits now, nobody is there.
    let r = rusp_core::receive(&opts, &code, &ropts(dst.path()), &NoEvents, |_| async {
        true
    })
    .await;
    assert!(matches!(r, Err(Error::NoPeer)), "{r:?}");
    assert_eq!(codes.try_recv().ok().map(|c| c.0), None);
    assert_eq!(std::fs::read_dir(dst.path()).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fixed_code_lets_an_early_receiver_in() {
    let relay = start_relay(RelayConfig::default()).await;
    let opts = relay_opts(&relay);
    let dst = tempfile::tempdir().unwrap();
    let code = Code::parse("123-456").unwrap();
    let ropts = ropts(dst.path());
    // The receiver typed the agreed code first and waits on the relay.
    let (r, s) = tokio::join!(
        rusp_core::receive(&opts, &code, &ropts, &NoEvents, |_| async { true }),
        async {
            sleep(Duration::from_millis(300)).await;
            rusp_core::send(&opts, &code, text("agreed"), &NoEvents).await
        }
    );
    s.unwrap();
    assert_eq!(r.unwrap().text.as_deref(), Some("agreed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn busy_rooms_are_redrawn_before_anything_is_shown() {
    let relay = start_relay(unlimited()).await;
    // Another sender waiting in every six-digit room.
    let mut holders = Vec::new();
    for p in 0..100 {
        match reserve(&relay, None, room_of(p), Role::Sender)
            .await
            .unwrap()
        {
            Reservation::Waiting(w) => holders.push(w),
            _ => panic!("room {p:02} should be free"),
        }
    }
    let events = Recorder::default();
    let r =
        rusp_core::send_with_new_code(&relay_opts(&relay), CodeStyle::Digits, text("hi"), &events)
            .await;
    assert!(matches!(r, Err(Error::CodeInUse)), "{r:?}");
    assert_eq!(events.codes(), 0);
}

/// A relay that speaks just enough of the protocol: connection `i` gets
/// `answers[i]` (or the last one), a delay and the first status. A waiting
/// connection is held open. Returns its address and each request's room.
async fn scripted_relay(answers: Vec<(Duration, u8)>) -> (String, Arc<Mutex<Vec<RoomId>>>) {
    const WAITING: u8 = 0x00;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let rooms = Arc::new(Mutex::new(Vec::new()));
    let seen = rooms.clone();
    tokio::spawn(async move {
        let mut script = answers.into_iter();
        let mut answer = (Duration::ZERO, WAITING);
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            answer = script.next().unwrap_or(answer);
            let (delay, status) = answer;
            let rooms = seen.clone();
            tokio::spawn(async move {
                let mut hello = [0u8; 5];
                s.read_exact(&mut hello).await.unwrap();
                // Status OK and a challenge, then the request.
                s.write_all(&[0u8; 33]).await.unwrap();
                let mut req = [0u8; 65];
                s.read_exact(&mut req).await.unwrap();
                rooms.lock().unwrap().push(req[1..33].try_into().unwrap());
                sleep(delay).await;
                s.write_all(&[status]).await.unwrap();
                if status == WAITING {
                    let _ = s.read(&mut [0u8; 1]).await;
                }
            });
        }
    });
    (addr, rooms)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_busy_room_changes_the_shown_code() {
    const BUSY: u8 = 0x12;
    // The relay only says the room is taken after the code had to be shown.
    let (relay, rooms) =
        scripted_relay(vec![(Duration::from_secs(2), BUSY), (Duration::ZERO, 0)]).await;
    let (events, mut codes) = code_events();
    let sender = tokio::spawn(async move {
        rusp_core::send_with_new_code(&relay_opts(&relay), CodeStyle::Digits, text("hi"), &events)
            .await
    });
    let (first, changed) = next_code(&mut codes).await;
    assert!(!changed);
    let (second, changed) = next_code(&mut codes).await;
    assert!(changed);
    assert_ne!(first.prefix(), second.prefix());
    assert_eq!(*rooms.lock().unwrap(), [first.room(), second.room()]);
    sender.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn receivers_waiting_early_are_squatters() {
    let relay = start_relay(unlimited()).await;
    // A receiver already waiting in every six-digit room.
    let mut squatters = Vec::new();
    for p in 0..100 {
        let Reservation::Waiting(w) = reserve(&relay, None, room_of(p), Role::Receiver)
            .await
            .unwrap()
        else {
            panic!("room {p:02} should be free");
        };
        squatters.push(tokio::spawn(async move {
            let mut s = w.paired(None).await.unwrap();
            let mut heard = Vec::new();
            let _ = s.read_to_end(&mut heard).await;
            heard.len()
        }));
    }
    let events = Recorder::default();
    let r =
        rusp_core::send_with_new_code(&relay_opts(&relay), CodeStyle::Digits, text("hi"), &events)
            .await;
    assert!(matches!(r, Err(Error::CodeInUse)), "{r:?}");
    assert_eq!(events.codes(), 0);
    let warnings = events.warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("occupying codes"));

    // The sender met one squatter per code it drew (the first and five
    // redraws), and hung up on each without a key exchange message.
    let mut met = Vec::new();
    for _ in 0..40 {
        if squatters.iter().filter(|h| h.is_finished()).count() == 6 {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    for h in squatters {
        if h.is_finished() {
            met.push(h.await.unwrap());
        } else {
            h.abort();
        }
    }
    assert_eq!(met, [0; 6]);
}

#[tokio::test(flavor = "multi_thread")]
async fn receivers_joining_before_the_code_is_shown_are_squatters() {
    let relay = start_relay(RelayConfig::default()).await;
    let opts = Options {
        relay: Some(relay.clone()),
        ..lan_opts()
    };
    // Someone nearby hears the sender's LAN check, which names its room, and
    // joins that room on the relay while the check still holds the code back.
    let ear = UdpSocket::bind(("0.0.0.0", opts.discovery_port))
        .await
        .unwrap();
    let squatter = tokio::spawn({
        let relay = relay.clone();
        async move {
            let mut buf = [0u8; 64];
            let room: RoomId = loop {
                let (n, _) = ear.recv_from(&mut buf).await.unwrap();
                if n == 40 && &buf[..8] == b"RUSPQRY1" {
                    break buf[8..40].try_into().unwrap();
                }
            };
            drop(ear);
            // Join right away: whichever side reaches the relay first, the
            // pairing happens before the 300 ms check lets the code be shown.
            let mut s = match reserve(&relay, None, room, Role::Receiver).await.unwrap() {
                Reservation::Paired(s) => s,
                Reservation::Waiting(w) => w.paired(Some(Duration::from_secs(5))).await.unwrap(),
                Reservation::Busy => panic!("a receiver should find the room free"),
            };
            let mut heard = Vec::new();
            let _ = timeout(Duration::from_secs(5), s.read_to_end(&mut heard)).await;
            (room, heard.len())
        }
    });
    let (events, mut codes) = code_events();
    let sender = tokio::spawn({
        let opts = opts.clone();
        async move { rusp_core::send_with_new_code(&opts, CodeStyle::Digits, text("hi"), &events).await }
    });

    // Hung up on without a key exchange message, and another code drawn.
    let (squatted, heard) = squatter.await.unwrap();
    assert_eq!(heard, 0);
    let (code, changed) = next_code(&mut codes).await;
    assert!(!changed, "the squatted code was never shown");
    assert_ne!(code.room(), squatted);

    let dst = tempfile::tempdir().unwrap();
    let r = rusp_core::receive(
        &relay_opts(&relay),
        &code,
        &ropts(dst.path()),
        &NoEvents,
        |_| async { true },
    )
    .await
    .unwrap();
    assert_eq!(r.text.as_deref(), Some("hi"));
    sender.await.unwrap().unwrap();
}

/// Ask on the LAN, as a receiver does, for the port the sender of `room`
/// listens on.
async fn lan_port(discovery_port: u16, room: &RoomId) -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query = [b"RUSPQRY1".as_slice(), room].concat();
    let mut buf = [0u8; 64];
    loop {
        let _ = sock.send_to(&query, ("127.0.0.1", discovery_port)).await;
        if let Ok(Ok((n, _))) = timeout(Duration::from_millis(50), sock.recv_from(&mut buf)).await
            && n >= 42
            && buf[8..40] == room[..]
        {
            return u16::from_be_bytes([buf[40], buf[41]]);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lan_receiver_midway_through_its_hello_is_kept() {
    // The relay answers only after the sender is listening on the LAN, while
    // a receiver there is between the two halves of its hello.
    let (relay, _) = scripted_relay(vec![(Duration::from_secs(1), 0)]).await;
    let opts = Options {
        relay: Some(relay),
        ..lan_opts()
    };
    let code = Code::parse("123-456").unwrap();
    let room = code.room();
    let sender = tokio::spawn({
        let (opts, code) = (opts.clone(), code.clone());
        async move { rusp_core::send(&opts, &code, text("hi"), &NoEvents).await }
    });
    let port = timeout(Duration::from_secs(5), lan_port(opts.discovery_port, &room))
        .await
        .expect("the sender listens on the LAN");
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let hello = [b"RUSPLAN1".as_slice(), &room].concat();
    s.write_all(&hello[..20]).await.unwrap();
    sleep(Duration::from_millis(1200)).await;
    s.write_all(&hello[20..]).await.unwrap();
    assert_eq!(s.read_u8().await.unwrap(), 1, "let in");
    sender.abort();
}

/// A UDP responder on `port` that answers every query with `answer(room)`,
/// and remembers the rooms asked about.
async fn fake_beacons(
    port: u16,
    answer: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
) -> Arc<Mutex<HashSet<RoomId>>> {
    let sock = UdpSocket::bind(("0.0.0.0", port)).await.unwrap();
    let rooms = Arc::new(Mutex::new(HashSet::new()));
    let seen = rooms.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                continue;
            };
            if n != 40 || &buf[..8] != b"RUSPQRY1" {
                continue;
            }
            seen.lock().unwrap().insert(buf[8..40].try_into().unwrap());
            for packet in answer(&buf[8..40]) {
                let _ = sock.send_to(&packet, from).await;
            }
        }
    });
    rooms
}

fn answer_v1(room: &[u8], port: u16) -> Vec<u8> {
    [b"RUSPANS1".as_slice(), room, &port.to_be_bytes()].concat()
}

fn answer_v2(room: &[u8], port: u16, instance: u8) -> Vec<u8> {
    [
        b"RUSPANS2".as_slice(),
        room,
        &port.to_be_bytes(),
        &[instance; 16],
    ]
    .concat()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_senders_nearby_make_the_receiver_refuse() {
    let opts = lan_opts();
    fake_beacons(opts.discovery_port, |room| {
        vec![answer_v2(room, 5001, 1), answer_v2(room, 5002, 2)]
    })
    .await;
    let dst = tempfile::tempdir().unwrap();
    let code = Code::parse("482 913").unwrap();
    let r = rusp_core::receive(&opts, &code, &ropts(dst.path()), &NoEvents, |_| async {
        true
    })
    .await
    .unwrap_err();
    assert!(matches!(&r, Error::Ambiguous(p) if p == "48"), "{r:?}");
    assert_eq!(
        r.to_string(),
        "two devices nearby are using codes that start with 48. Ask the sender for a new code"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_room_taken_nearby_gets_a_new_code() {
    let opts = lan_opts();
    let asked = fake_beacons(opts.discovery_port, |room| vec![answer_v1(room, 5001)]).await;
    let events = Recorder::default();
    let r = rusp_core::send_with_new_code(&opts, CodeStyle::Digits, text("hi"), &events).await;
    assert!(matches!(r, Err(Error::CodeInUse)), "{r:?}");
    assert_eq!(events.codes(), 0);
    // The first code and five redraws, each in a room of its own.
    assert_eq!(asked.lock().unwrap().len(), 6);
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_limits_each_address() {
    let relay = start_relay(RelayConfig {
        max_waiting_per_ip: 2,
        joins_per_minute: 4,
        ..Default::default()
    })
    .await;
    let join = |p| {
        let relay = relay.clone();
        async move {
            reserve(&relay, None, room_of(p), Role::Sender)
                .await
                .unwrap()
        }
    };
    let a = join(1).await;
    let b = join(2).await;
    assert!(matches!(a, Reservation::Waiting(_)));
    assert!(matches!(b, Reservation::Waiting(_)));
    // A third waiting connection from the same address.
    assert!(matches!(join(3).await, Reservation::Busy));

    drop((a, b));
    sleep(Duration::from_millis(200)).await;
    let d = join(4).await;
    assert!(matches!(d, Reservation::Waiting(_)));
    // Only one is waiting now, but this is the fifth join within a minute.
    assert!(matches!(join(5).await, Reservation::Busy));
}
