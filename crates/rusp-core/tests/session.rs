//! Sessions over in-memory links, with one side scripted by hand.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusp_core::crypto::{Role, SecureChannel};
use rusp_core::events::NoEvents;
use rusp_core::protocol::{KIND_DATA, KIND_MSG, Msg, Offer};
use rusp_core::{
    Code, Error, Event, FileMeta, Link, Options, ReceiveOptions, SendRequest, Via, receive_session,
    send_session,
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

type Channel = SecureChannel<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

/// A sender's and a receiver's channel, connected in memory.
async fn channels() -> (Channel, Channel) {
    let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
    let (a, b) = tokio::io::duplex(1 << 20);
    let c2 = code.clone();
    let r = tokio::spawn(async move { SecureChannel::handshake(b, &c2, Role::Receiver).await });
    let s = SecureChannel::handshake(a, &code, Role::Sender)
        .await
        .unwrap();
    (s, r.await.unwrap().unwrap())
}

fn link<R, W>(ch: SecureChannel<R, W>) -> Link
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    Link::new(ch, Via::Lan("in memory".into()))
}

/// A shared default [`Options`] with no direct-link provider, borrowable for
/// the whole test (the futures outlive each call).
fn opts() -> &'static Options {
    static O: std::sync::OnceLock<Options> = std::sync::OnceLock::new();
    O.get_or_init(Options::default)
}

fn ropts(dir: &std::path::Path) -> ReceiveOptions {
    ReceiveOptions {
        out_dir: dir.into(),
        overwrite: false,
    }
}

#[derive(Default, Clone)]
struct Recorder(Arc<Mutex<Vec<Event>>>);

impl rusp_core::EventSink for Recorder {
    fn emit(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }
}

impl Recorder {
    fn cancelled(&self) -> bool {
        self.0
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, Event::Cancelled))
    }
}

/// Signals when `decide` is asked, and when its future is dropped.
struct Asked {
    asked: Option<oneshot::Sender<()>>,
    _alive: oneshot::Sender<()>,
}

#[tokio::test(flavor = "multi_thread")]
async fn sender_leaving_withdraws_the_question() {
    let dst = tempfile::tempdir().unwrap();
    let (s, r) = channels().await;
    let sender = tokio::spawn(async move {
        let req = SendRequest {
            text: Some("hello".into()),
            ..Default::default()
        };
        send_session(link(s), req, opts(), &NoEvents).await
    });

    let (asked_tx, asked_rx) = oneshot::channel();
    let (alive_tx, mut alive_rx) = oneshot::channel::<()>();
    let mut guard = Asked {
        asked: Some(asked_tx),
        _alive: alive_tx,
    };
    let events = Recorder::default();
    let ropts = ropts(dst.path());
    let receiving = receive_session(link(r), &ropts, opts(), &events, |_| async move {
        let _ = guard.asked.take().unwrap().send(());
        let _keep = guard;
        std::future::pending::<bool>().await
    });
    let quit = async {
        asked_rx.await.unwrap();
        sender.abort();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(receiving, quit)
    })
    .await
    .expect("the question was withdrawn");

    assert!(matches!(result, Err(Error::PeerCancelled(_))), "{result:?}");
    assert!(events.cancelled());
    // The decide future is gone.
    assert!(matches!(
        alive_rx.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    assert_eq!(std::fs::read_dir(dst.path()).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn sender_resetting_withdraws_the_question() {
    let dst = tempfile::tempdir().unwrap();
    let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let c2 = code.clone();
    let sender = tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        // Closing resets the connection, as Windows does when a process exits.
        tcp.set_zero_linger().unwrap();
        let mut s = SecureChannel::handshake(tcp, &c2, Role::Sender)
            .await
            .unwrap();
        s.send_msg(&Msg::Offer(Offer {
            text: Some("hi".into()),
            ..Offer::default()
        }))
        .await
        .unwrap();
        s.flush().await.unwrap();
        s
    });
    let (tcp, _) = listener.accept().await.unwrap();
    let r = SecureChannel::handshake(tcp, &code, Role::Receiver)
        .await
        .unwrap();
    let s = sender.await.unwrap();

    let (asked_tx, asked_rx) = oneshot::channel();
    let events = Recorder::default();
    let ropts = ropts(dst.path());
    let receiving = receive_session(link(r), &ropts, opts(), &events, |_| async move {
        let _ = asked_tx.send(());
        std::future::pending::<bool>().await
    });
    let quit = async {
        asked_rx.await.unwrap();
        drop(s);
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(receiving, quit)
    })
    .await
    .expect("the question was withdrawn");

    assert!(matches!(result, Err(Error::PeerCancelled(_))), "{result:?}");
    assert!(events.cancelled());
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_message_withdraws_the_question() {
    let dst = tempfile::tempdir().unwrap();
    let (mut s, r) = channels().await;
    let events = Recorder::default();
    let ropts = ropts(dst.path());
    let receiving = receive_session(link(r), &ropts, opts(), &events, |_| {
        std::future::pending::<bool>()
    });
    let sending = async {
        let offer = Offer {
            text: Some("hi".into()),
            features: vec!["cancel".into()],
            ..Offer::default()
        };
        s.send_msg(&Msg::Offer(offer)).await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        s.send_msg(&Msg::Ping).await.unwrap();
        s.send_msg(&Msg::Cancel {
            reason: "changed my mind".into(),
        })
        .await
        .unwrap();
        s.flush().await.unwrap();
        s
    };
    let (result, _s) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(receiving, sending)
    })
    .await
    .unwrap();
    assert!(
        matches!(&result, Err(Error::PeerCancelled(r)) if r == "changed my mind"),
        "{result:?}"
    );
    assert!(events.cancelled());
}

#[tokio::test(flavor = "multi_thread")]
async fn sender_cancelling_before_the_answer_says_so() {
    // Nothing is agreed on a code link until the answer.
    let (s, mut r) = channels().await;
    let send_opts = Options::default();
    let req = SendRequest {
        text: Some("hi".into()),
        ..Default::default()
    };
    let sending = send_session(link(s), req, &send_opts, &NoEvents);
    let receiver = async {
        let offer = r.recv_msg().await.unwrap();
        assert!(matches!(offer, Msg::Offer(_)), "{offer:?}");
        send_opts.cancel.cancel();
        r.recv_msg().await
    };
    let (sent, told) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(sending, receiver)
    })
    .await
    .expect("the sender stopped");
    assert!(matches!(sent, Err(Error::Cancelled)), "{sent:?}");
    assert!(matches!(told, Ok(Msg::Cancel { .. })), "{told:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_while_checking_partial_files_is_heard_at_once() {
    let dst = tempfile::tempdir().unwrap();
    // Far slower to check than a message is to arrive.
    std::fs::write(dst.path().join("big.bin.rusp-part"), vec![7u8; 32 << 20]).unwrap();
    let (mut s, r) = channels().await;
    // The sender gives up while the receiver accepts.
    let offer = Offer {
        files: vec![FileMeta {
            path: "big.bin".into(),
            size: 1 << 30,
        }],
        features: vec!["cancel".into()],
        ..Offer::default()
    };
    s.send_msg(&Msg::Offer(offer)).await.unwrap();
    s.send_msg(&Msg::Cancel {
        reason: "changed my mind".into(),
    })
    .await
    .unwrap();
    s.flush().await.unwrap();
    let events = Recorder::default();
    let ropts = ropts(dst.path());
    let result = receive_session(link(r), &ropts, opts(), &events, |_| async { true }).await;
    assert!(
        matches!(&result, Err(Error::PeerCancelled(r)) if r == "changed my mind"),
        "{result:?}"
    );
    // The question was answered, but the answer never went out.
    assert!(!events.cancelled());
    let after = tokio::time::timeout(Duration::from_secs(10), s.recv_msg())
        .await
        .expect("the receiver closed the link");
    assert!(after.is_err(), "{after:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quick_answer_is_not_a_cancellation() {
    let dst = tempfile::tempdir().unwrap();
    let (mut s, r) = channels().await;
    s.send_msg(&Msg::Offer(Offer {
        text: Some("hi".into()),
        ..Offer::default()
    }))
    .await
    .unwrap();
    s.flush().await.unwrap();
    // Gone before the receiver even looks, but the answer is already there.
    drop(s);
    let events = Recorder::default();
    let ropts = ropts(dst.path());
    let result = receive_session(link(r), &ropts, opts(), &events, |_| async { false }).await;
    assert!(!events.cancelled());
    assert!(
        matches!(
            result,
            Err(Error::Declined(_) | Error::Io(_) | Error::ConnectionLost(_))
        ),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupted_file_keeps_every_byte_received() {
    let dst = tempfile::tempdir().unwrap();
    let (mut s, r) = channels().await;
    let data: Vec<u8> = (0..(3 << 20) + 12_345u32)
        .map(|i| (i % 253) as u8)
        .collect();
    let ropts = ropts(dst.path());
    let receiving = receive_session(link(r), &ropts, opts(), &NoEvents, |_| async { true });
    let sending = async {
        let offer = Offer {
            files: vec![FileMeta {
                path: "big.bin".into(),
                size: 10 << 20,
            }],
            ..Offer::default()
        };
        s.send_msg(&Msg::Offer(offer)).await.unwrap();
        s.flush().await.unwrap();
        assert!(matches!(s.recv_msg().await.unwrap(), Msg::Accept { .. }));
        s.send_msg(&Msg::FileStart {
            index: 0,
            offset: 0,
        })
        .await
        .unwrap();
        for chunk in data.chunks(100_000) {
            s.send_frame(KIND_DATA, chunk).await.unwrap();
        }
        s.flush().await.unwrap();
        // The sender dies mid-file.
        drop(s);
    };
    let (result, ()) = tokio::join!(receiving, sending);
    assert!(
        matches!(result, Err(Error::ConnectionLost(_))),
        "{result:?}"
    );
    let part = std::fs::read(dst.path().join("big.bin.rusp-part")).unwrap();
    assert_eq!(part.len(), data.len());
    assert!(part == data);
}

/// Every message type v0.1.0 knew; it fails on any other.
const V1_TYPES: [&str; 8] = [
    "offer",
    "accept",
    "decline",
    "file_start",
    "file_end",
    "done",
    "finished",
    "error",
];

#[tokio::test(flavor = "multi_thread")]
async fn v1_receiver_only_gets_v1_messages() {
    let src = tempfile::tempdir().unwrap();
    let data = vec![42u8; 300_000];
    std::fs::write(src.path().join("a.bin"), &data).unwrap();
    let mut req = SendRequest {
        text: Some("for an old friend".into()),
        ..Default::default()
    };
    req.add_path(&src.path().join("a.bin")).unwrap();

    let (s, mut r) = channels().await;
    let sending = send_session(link(s), req, opts(), &NoEvents);
    let old_receiver = async {
        let mut types = Vec::new();
        let mut bytes = 0;
        loop {
            let (kind, payload) = r.recv_frame().await.unwrap();
            if kind == KIND_DATA {
                bytes += payload.len();
                continue;
            }
            assert_eq!(kind, KIND_MSG);
            let msg: serde_json::Value = serde_json::from_slice(payload).unwrap();
            let ty = msg["type"].as_str().unwrap().to_string();
            assert!(V1_TYPES.contains(&ty.as_str()), "v0.1 can't read {msg}");
            match ty.as_str() {
                "offer" => {
                    // What v0.1 read from an offer is all still there.
                    assert_eq!(msg["files"][0]["path"], "a.bin");
                    assert_eq!(msg["text"], "for an old friend");
                    r.send_frame(KIND_MSG, br#"{"type":"accept","resume":[null]}"#)
                        .await
                        .unwrap();
                    r.flush().await.unwrap();
                }
                "file_end" => {
                    assert_eq!(msg["hash"], blake3::hash(&data).to_hex().as_str());
                }
                "done" => {
                    r.send_frame(KIND_MSG, br#"{"type":"finished"}"#)
                        .await
                        .unwrap();
                    r.flush().await.unwrap();
                    types.push(ty);
                    break;
                }
                _ => {}
            }
            types.push(ty);
        }
        (types, bytes)
    };
    let (sent, (types, bytes)) = tokio::join!(sending, old_receiver);
    sent.unwrap();
    assert_eq!(bytes, data.len());
    assert_eq!(types, ["offer", "file_start", "file_end", "done"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn v1_sender_gets_a_v1_accept() {
    let dst = tempfile::tempdir().unwrap();
    let data = b"from the old days".to_vec();
    let (mut s, r) = channels().await;
    let ropts = ropts(dst.path());
    let receiving = receive_session(link(r), &ropts, opts(), &NoEvents, |_| async { true });
    let old_sender = async {
        let offer = format!(
            r#"{{"type":"offer","version":1,"files":[{{"path":"old.txt","size":{}}}],"dirs":[],"text":null}}"#,
            data.len()
        );
        s.send_frame(KIND_MSG, offer.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let (kind, accept) = s.recv_frame().await.unwrap();
        assert_eq!(kind, KIND_MSG);
        assert_eq!(accept, br#"{"type":"accept","resume":[null]}"#);
        s.send_frame(KIND_MSG, br#"{"type":"file_start","index":0,"offset":0}"#)
            .await
            .unwrap();
        s.send_frame(KIND_DATA, &data).await.unwrap();
        let end = format!(
            r#"{{"type":"file_end","index":0,"hash":"{}"}}"#,
            blake3::hash(&data).to_hex()
        );
        s.send_frame(KIND_MSG, end.as_bytes()).await.unwrap();
        s.send_frame(KIND_MSG, br#"{"type":"done"}"#).await.unwrap();
        s.flush().await.unwrap();
        let (_, finished) = s.recv_frame().await.unwrap();
        assert_eq!(finished, br#"{"type":"finished"}"#);
    };
    let (received, ()) = tokio::join!(receiving, old_sender);
    received.unwrap();
    assert_eq!(std::fs::read(dst.path().join("old.txt")).unwrap(), data);
}
