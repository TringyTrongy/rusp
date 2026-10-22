use std::path::Path;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use rusp_core::crypto::Role;
use rusp_core::relay::{Relay, RelayConfig};
use rusp_core::{
    Code, CodeStyle, Error, Event, Options, ReceiveOptions, SendRequest, Source, events::NoEvents,
};

async fn start_relay(password: Option<&str>) -> String {
    let relay = Relay::bind(
        &["127.0.0.1:0".to_string()],
        RelayConfig {
            password: password.map(Into::into),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let addr = relay.local_addrs()[0].to_string();
    tokio::spawn(relay.run());
    addr
}

fn relay_opts(addr: &str, password: Option<&str>) -> Options {
    Options {
        relay: Some(addr.into()),
        relay_password: password.map(Into::into),
        lan: false,
        peer_timeout: Duration::from_secs(10),
        ..Options::default()
    }
}

/// Each LAN test gets its own discovery port so tests can run in parallel.
fn lan_opts() -> Options {
    static NEXT: AtomicU16 = AtomicU16::new(39_100);
    Options {
        relay: None,
        lan: true,
        discovery_port: NEXT.fetch_add(1, Ordering::Relaxed),
        lan_search: Duration::from_secs(3),
        ..Options::default()
    }
}

fn pseudo_random(len: usize, seed: u8) -> Vec<u8> {
    let mut x = seed as u32 | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn make_tree(root: &Path) {
    std::fs::create_dir_all(root.join("album/raw")).unwrap();
    std::fs::create_dir_all(root.join("album/empty")).unwrap();
    std::fs::write(root.join("album/a.bin"), pseudo_random(3 << 20, 1)).unwrap();
    std::fs::write(root.join("album/raw/b.bin"), pseudo_random(700_001, 2)).unwrap();
    std::fs::write(root.join("album/zero.txt"), b"").unwrap();
    std::fs::write(root.join("note.txt"), b"hello rusp").unwrap();
}

fn assert_same(a: &Path, b: &Path) {
    assert_eq!(
        std::fs::read(a).unwrap(),
        std::fs::read(b).unwrap(),
        "{} differs",
        b.display()
    );
}

async fn transfer(
    send_opts: Options,
    recv_opts: Options,
    send_code: Code,
    recv_code: Code,
    req: SendRequest,
    out: &Path,
) -> (
    rusp_core::Result<()>,
    rusp_core::Result<rusp_core::ReceiveSummary>,
) {
    let ropts = ReceiveOptions {
        out_dir: out.to_path_buf(),
        overwrite: false,
    };
    let sender = async { rusp_core::send(&send_opts, &send_code, req, &NoEvents).await };
    let receiver = async {
        // Give the sender a head start, as a human would.
        tokio::time::sleep(Duration::from_millis(200)).await;
        rusp_core::receive(&recv_opts, &recv_code, &ropts, &NoEvents, |_| async {
            true
        })
        .await
    };
    tokio::join!(sender, receiver)
}

#[tokio::test(flavor = "multi_thread")]
async fn sends_tree_and_text_through_relay() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    make_tree(src.path());
    let mut req = SendRequest {
        text: Some("here you go".into()),
        ..Default::default()
    };
    req.add_path(&src.path().join("album")).unwrap();
    req.add_path(&src.path().join("note.txt")).unwrap();

    let relay = start_relay(None).await;
    let code = Code::generate();
    let (s, r) = transfer(
        relay_opts(&relay, None),
        relay_opts(&relay, None),
        code.clone(),
        code,
        req,
        dst.path(),
    )
    .await;
    s.unwrap();
    let summary = r.unwrap();
    assert_eq!(summary.text.as_deref(), Some("here you go"));
    assert_eq!(summary.files.len(), 4);
    for f in [
        "album/a.bin",
        "album/raw/b.bin",
        "album/zero.txt",
        "note.txt",
    ] {
        assert_same(&src.path().join(f), &dst.path().join(f));
    }
    assert!(dst.path().join("album/empty").is_dir());
}

#[tokio::test(flavor = "multi_thread")]
async fn sends_directly_on_lan() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    make_tree(src.path());
    let mut req = SendRequest::default();
    req.add_path(&src.path().join("note.txt")).unwrap();

    let opts = lan_opts();
    let code = Code::generate();
    let (s, r) = transfer(opts.clone(), opts, code.clone(), code, req, dst.path()).await;
    s.unwrap();
    let summary = r.unwrap();
    assert!(matches!(summary.via, rusp_core::Via::Lan(_)));
    assert_same(&src.path().join("note.txt"), &dst.path().join("note.txt"));
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_code_fails_cleanly_on_both_sides() {
    let relay = start_relay(None).await;
    let dst = tempfile::tempdir().unwrap();
    let mut req = SendRequest::default();
    req.add_file(
        "x.txt",
        3,
        Source::opener(|| unreachable!("must not read before key check")),
    )
    .unwrap();
    let good = Code::parse("4242-alpha-bravo-charlie").unwrap();
    let bad = Code::parse("4242-alpha-bravo-delta").unwrap(); // same room, wrong secret
    let (s, r) = transfer(
        relay_opts(&relay, None),
        relay_opts(&relay, None),
        good,
        bad,
        req,
        dst.path(),
    )
    .await;
    assert!(matches!(s, Err(Error::WrongCode(Role::Sender))), "{s:?}");
    assert!(matches!(r, Err(Error::WrongCode(Role::Receiver))), "{r:?}");
    assert_eq!(std::fs::read_dir(dst.path()).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn resumes_matching_partial_and_restarts_mismatched() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let data = pseudo_random(2_000_000, 7);
    std::fs::write(src.path().join("good.bin"), &data).unwrap();
    std::fs::write(src.path().join("bad.bin"), &data).unwrap();
    // A correct prefix, and a prefix that was corrupted.
    std::fs::write(dst.path().join("good.bin.rusp-part"), &data[..1_234_567]).unwrap();
    let mut corrupt = data[..999_999].to_vec();
    corrupt[10] ^= 0xff;
    std::fs::write(dst.path().join("bad.bin.rusp-part"), &corrupt).unwrap();

    let mut req = SendRequest::default();
    req.add_path(&src.path().join("good.bin")).unwrap();
    req.add_path(&src.path().join("bad.bin")).unwrap();
    let relay = start_relay(None).await;
    let code = Code::generate();
    let (s, r) = transfer(
        relay_opts(&relay, None),
        relay_opts(&relay, None),
        code.clone(),
        code,
        req,
        dst.path(),
    )
    .await;
    s.unwrap();
    r.unwrap();
    assert_same(&src.path().join("good.bin"), &dst.path().join("good.bin"));
    assert_same(&src.path().join("bad.bin"), &dst.path().join("bad.bin"));
    assert!(!dst.path().join("good.bin.rusp-part").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn keeps_existing_files() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("doc.txt"), b"new").unwrap();
    std::fs::write(dst.path().join("doc.txt"), b"old").unwrap();
    let mut req = SendRequest::default();
    req.add_path(&src.path().join("doc.txt")).unwrap();
    let relay = start_relay(None).await;
    let code = Code::generate();
    let (s, r) = transfer(
        relay_opts(&relay, None),
        relay_opts(&relay, None),
        code.clone(),
        code,
        req,
        dst.path(),
    )
    .await;
    s.unwrap();
    r.unwrap();
    assert_eq!(std::fs::read(dst.path().join("doc.txt")).unwrap(), b"old");
    assert_eq!(
        std::fs::read(dst.path().join("doc (1).txt")).unwrap(),
        b"new"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_password_is_enforced() {
    let relay = start_relay(Some("s3cret")).await;
    let dst = tempfile::tempdir().unwrap();
    let code = Code::generate();
    let ropts = ReceiveOptions {
        out_dir: dst.path().into(),
        overwrite: false,
    };
    let r = rusp_core::receive(
        &relay_opts(&relay, Some("nope")),
        &code,
        &ropts,
        &NoEvents,
        |_| async { true },
    )
    .await;
    assert!(
        matches!(&r, Err(Error::Relay(m)) if m.contains("password")),
        "{r:?}"
    );

    let req = SendRequest {
        text: Some("authorised".into()),
        ..Default::default()
    };
    let (s, r) = transfer(
        relay_opts(&relay, Some("s3cret")),
        relay_opts(&relay, Some("s3cret")),
        code.clone(),
        code,
        req,
        dst.path(),
    )
    .await;
    s.unwrap();
    assert_eq!(r.unwrap().text.as_deref(), Some("authorised"));
}

#[tokio::test(flavor = "multi_thread")]
async fn declined_offer_reaches_sender() {
    let relay = start_relay(None).await;
    let dst = tempfile::tempdir().unwrap();
    let code = Code::generate();
    let ropts = ReceiveOptions {
        out_dir: dst.path().into(),
        overwrite: false,
    };
    let opts = relay_opts(&relay, None);
    let req = SendRequest {
        text: Some("hi".into()),
        ..Default::default()
    };
    let (s, r) = tokio::join!(rusp_core::send(&opts, &code, req, &NoEvents), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        rusp_core::receive(&opts, &code, &ropts, &NoEvents, |_| async { false }).await
    });
    assert!(matches!(s, Err(Error::Declined(_))), "{s:?}");
    assert!(matches!(r, Err(Error::Declined(_))), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn second_sender_in_a_taken_room_is_told_so() {
    let relay = start_relay(None).await;
    let opts = relay_opts(&relay, None);
    let req = || SendRequest {
        text: Some("hi".into()),
        ..Default::default()
    };
    // Both codes start with "12", so they share a room.
    let first = Code::parse("123-456").unwrap();
    let second = Code::parse("129-999").unwrap();
    let holder = tokio::spawn({
        let opts = opts.clone();
        async move { rusp_core::send(&opts, &first, req(), &NoEvents).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let r = rusp_core::send(&opts, &second, req(), &NoEvents).await;
    assert!(matches!(r, Err(Error::CodeInUse)), "{r:?}");
    holder.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn receiver_uses_the_code_a_sender_was_given() {
    let relay = start_relay(None).await;
    let opts = relay_opts(&relay, None);
    let dst = tempfile::tempdir().unwrap();
    let ropts = ReceiveOptions {
        out_dir: dst.path().into(),
        overwrite: false,
    };
    let req = SendRequest {
        text: Some("picked for me".into()),
        ..Default::default()
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let events = move |e: Event| {
        if let Event::Code { code, .. } = e {
            let _ = tx.send(code);
        }
    };
    let (s, r) = tokio::join!(
        rusp_core::send_with_new_code(&opts, CodeStyle::Digits, req, &events),
        async {
            let code = Code::parse(&rx.recv().await.unwrap()).unwrap();
            assert!(code.is_numeric());
            tokio::time::sleep(Duration::from_millis(200)).await;
            rusp_core::receive(&opts, &code, &ropts, &NoEvents, |_| async { true }).await
        }
    );
    s.unwrap();
    assert_eq!(r.unwrap().text.as_deref(), Some("picked for me"));
}
