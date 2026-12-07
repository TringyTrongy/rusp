//! The send and receive state machines.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufWriter};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use crate::code::{Code, CodeStyle};
use crate::crypto::{self, Role};
use crate::direct::invite::{self, Invite};
use crate::direct::upgrade::{self, DirectSession, Start, Upgrade};
use crate::direct::{DirectCaps, PeerTrust, Side};
use crate::error::{Error, Result, broke};
use crate::events::{Event, EventSink, PeerView, Via};
use crate::protocol::{Features, FileMeta, Msg, Offer, PROTOCOL_VERSION, Resume};
use crate::session::{
    self, FrameSink, FrameSource, Inbound, Link, Outgoing, Place, Position, Stop,
};
use crate::transport::{self, CodeChoice, Options};
use crate::util::{part_path, sanitize_rel_path, unique_path};

const CHUNK: usize = 128 << 10;
/// How long telling the other side why the transfer stopped may take.
const TELL_WITHIN: Duration = Duration::from_secs(1);
const PROGRESS_EVERY: Duration = Duration::from_millis(80);
/// How often, in file offset, the sender keeps a copy of its hasher.
const CHECKPOINT_EVERY: u64 = 16 << 20;
/// How many of those copies it keeps.
const CHECKPOINTS: usize = 4;

type Opener = Arc<dyn Fn() -> io::Result<std::fs::File> + Send + Sync>;

/// Stops a transfer from outside it: the app's Cancel button, Ctrl+C in a
/// terminal. A transfer takes it from [`Options::cancel`]; clones share it.
///
/// Once cancelled, the transfer stops where it is, tells the other side
/// with `Cancel` (when both understand it, within a second), takes down any
/// direct link, and ends with [`Error::Cancelled`]. The other side ends
/// with [`Error::PeerCancelled`] within a couple of seconds, whatever it
/// was doing. Partly received files are kept, so sending again resumes.
#[derive(Clone)]
pub struct Cancel(Arc<watch::Sender<bool>>);

impl Cancel {
    /// How long a frontend gives a cancelled transfer to end by itself
    /// before it drops or aborts it. Whatever was left then is still put
    /// right: every direct link comes down when dropped.
    pub const GRACE: Duration = Duration::from_secs(3);

    pub fn new() -> Cancel {
        Cancel(Arc::new(watch::Sender::new(false)))
    }

    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once cancelled.
    pub async fn cancelled(&self) {
        // Never fails: the sender lives as long as `self`.
        let _ = self.0.subscribe().wait_for(|&c| c).await;
    }
}

impl Default for Cancel {
    fn default() -> Self {
        Cancel::new()
    }
}

impl std::fmt::Debug for Cancel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Cancel").field(&self.is_cancelled()).finish()
    }
}

/// `fut`, unless `cancel` fires first.
pub(crate) async fn unless_cancelled<T>(
    cancel: &Cancel,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        r = fut => r,
        () = cancel.cancelled() => Err(Error::Cancelled),
    }
}

/// Tell the other side this one gave up, on every link in `links`.
async fn tell_cancelled(links: Vec<Outgoing>) {
    tracing::info!("cancelled here; telling the other side");
    session::cancel_on(links).await;
}

/// Where the bytes of a file to send come from.
#[derive(Clone)]
pub enum Source {
    Path(PathBuf),
    /// For platforms where files are handles rather than paths (Android content URIs).
    Opener(Opener),
}

impl Source {
    pub fn opener(f: impl Fn() -> io::Result<std::fs::File> + Send + Sync + 'static) -> Self {
        Source::Opener(Arc::new(f))
    }

    async fn open(&self) -> io::Result<File> {
        let this = self.clone();
        let std_file = tokio::task::spawn_blocking(move || match this {
            Source::Path(p) => std::fs::File::open(p),
            Source::Opener(f) => f(),
        })
        .await
        .map_err(io::Error::other)??;
        Ok(File::from_std(std_file))
    }
}

pub struct SendItem {
    /// Relative path with `/` separators as the receiver will see it.
    pub path: String,
    pub size: u64,
    pub source: Source,
}

#[derive(Default)]
pub struct SendRequest {
    pub files: Vec<SendItem>,
    pub dirs: Vec<String>,
    pub text: Option<String>,
}

impl SendRequest {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
            && self.dirs.is_empty()
            && self.text.as_deref().is_none_or(str::is_empty)
    }

    pub fn total_size(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }

    /// Add a single file under `name`.
    pub fn add_file(&mut self, name: impl Into<String>, size: u64, source: Source) -> Result<()> {
        let path = name.into();
        sanitize_rel_path(&path)?;
        if self.files.iter().any(|f| f.path == path) {
            return Err(Error::Input(format!("two items are both named {path:?}")));
        }
        self.files.push(SendItem { path, size, source });
        Ok(())
    }

    /// Add a file, or a directory with everything below it.
    pub fn add_path(&mut self, path: &Path) -> Result<()> {
        let meta = std::fs::metadata(path)
            .map_err(|e| Error::Input(format!("cannot read {}: {e}", path.display())))?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| {
                std::fs::canonicalize(path)
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            })
            .ok_or_else(|| Error::Input(format!("cannot send {} as a whole", path.display())))?;
        if meta.is_dir() {
            if self
                .files
                .iter()
                .any(|f| f.path.split('/').next() == Some(name.as_str()))
            {
                return Err(Error::Input(format!("two items are both named {name:?}")));
            }
            self.walk(path, &name)
        } else {
            self.add_file(name, meta.len(), Source::Path(path.to_path_buf()))
        }
    }

    fn walk(&mut self, dir: &Path, rel: &str) -> Result<()> {
        let read = |e: io::Error| Error::Input(format!("cannot read {}: {e}", dir.display()));
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map_err(read)?
            .collect::<io::Result<_>>()
            .map_err(read)?;
        entries.sort_by_key(|e| e.file_name());
        if entries.is_empty() {
            self.dirs.push(rel.to_string());
        }
        for entry in entries {
            let path = entry.path();
            let child = format!("{rel}/{}", entry.file_name().to_string_lossy());
            let ft = entry.file_type().map_err(read)?;
            if ft.is_dir() {
                self.walk(&path, &child)?;
            } else if ft.is_file() {
                let size = entry.metadata().map_err(read)?.len();
                self.add_file(child, size, Source::Path(path))?;
            } else if ft.is_symlink() {
                // Follow links to files; skip links to directories to avoid cycles.
                match std::fs::metadata(&path) {
                    Ok(m) if m.is_file() => self.add_file(child, m.len(), Source::Path(path))?,
                    _ => tracing::warn!("skipping link {}", path.display()),
                }
            }
        }
        Ok(())
    }

    fn offer(&self, features: Features, direct: Option<DirectCaps>) -> Offer {
        Offer {
            version: PROTOCOL_VERSION,
            files: self
                .files
                .iter()
                .map(|f| FileMeta {
                    path: f.path.clone(),
                    size: f.size,
                })
                .collect(),
            dirs: self.dirs.clone(),
            text: self.text.clone().filter(|t| !t.is_empty()),
            features: features.names(),
            direct,
            ..Offer::default()
        }
    }
}

/// The features this build offers over `opts`: migration always, direct
/// links only with a provider configured. Behaviour stays gated on the
/// subset the two sides agree on.
fn features_for(opts: &Options) -> Features {
    let mut f = Features::SUPPORTED;
    if opts.direct.is_some() {
        f = f | Features::DIRECT;
    }
    f
}

/// What this device can do towards a direct link, as it tells the peer.
fn own_caps(opts: &Options) -> Option<DirectCaps> {
    opts.direct.as_ref().map(|h| h.0.caps())
}

/// Whether both sides agreed to and can carry out link switching.
fn direct_on(opts: &Options, agreed: Features) -> bool {
    opts.direct.is_some() && agreed.contains(Features::DIRECT) && agreed.contains(Features::MIGRATE)
}

struct Progress<'a> {
    events: &'a dyn EventSink,
    /// Where each file starts in the running total, and its size.
    files: Vec<(u64, u64)>,
    total: u64,
    done: u64,
    index: usize,
    file_done: u64,
    file_size: u64,
    last: Instant,
    /// Bytes still to go, for a control side that wants to know.
    left: Option<&'a AtomicU64>,
}

impl<'a> Progress<'a> {
    fn new(events: &'a dyn EventSink, sizes: impl IntoIterator<Item = u64>) -> Self {
        let mut total = 0;
        let files: Vec<_> = sizes
            .into_iter()
            .map(|size| {
                total += size;
                (total - size, size)
            })
            .collect();
        events.emit(Event::Started {
            files: files.len(),
            total,
        });
        Self {
            events,
            files,
            total,
            done: 0,
            index: 0,
            file_done: 0,
            file_size: 0,
            last: Instant::now(),
            left: None,
        }
    }

    /// Keep `left` at the bytes still to go, starting from `from`.
    fn tracking(mut self, left: &'a AtomicU64, from: u64) -> Self {
        left.store(from, Ordering::Relaxed);
        self.left = Some(left);
        self
    }

    fn note_left(&self) {
        if let Some(left) = self.left {
            left.store(self.total.saturating_sub(self.done), Ordering::Relaxed);
        }
    }

    fn file_start(&mut self, index: usize, path: &str, offset: u64) {
        self.events.emit(Event::FileStarted {
            index,
            path: path.into(),
            size: self.files.get(index).map_or(0, |f| f.1),
            offset,
        });
        self.reposition(index, offset);
    }

    /// Carry on with file `index` from `offset`. Whatever came before is
    /// counted once, however often the transfer goes back over it.
    fn reposition(&mut self, index: usize, offset: u64) {
        let (start, size) = self.files.get(index).copied().unwrap_or_default();
        self.index = index;
        self.file_size = size;
        self.file_done = offset;
        self.done = start + offset;
        self.note_left();
        self.emit();
    }

    fn advance(&mut self, n: u64) {
        self.done += n;
        self.file_done += n;
        self.note_left();
        if self.last.elapsed() >= PROGRESS_EVERY {
            self.emit();
        }
    }

    fn file_done(&mut self, index: usize, path: &str) {
        self.emit();
        self.events.emit(Event::FileDone {
            index,
            path: path.into(),
        });
    }

    fn emit(&mut self) {
        self.last = Instant::now();
        self.events.emit(Event::Progress {
            index: self.index,
            file_done: self.file_done,
            file_size: self.file_size,
            done: self.done,
            total: self.total,
        });
    }
}

/// Run the key exchange for `code` over a fresh connection.
async fn open_link(stream: TcpStream, code: &Code, role: Role, via: Via) -> Result<Link> {
    let (r, w) = stream.into_split();
    let ch = crypto::handshake_pake(r, w, code.pake_params(), role)
        .await
        .map_err(|e| match e {
            Error::BadCode => Error::WrongCode(role),
            e => e,
        })?;
    Ok(Link::new(ch, via).with_trust(PeerTrust::Code))
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

/// Wait for the receiver of `code`, which the user chose, then send
/// everything in `req`. The code is announced with [`Event::Code`] once its
/// room is reserved; if another transfer holds the room, this fails with
/// [`Error::CodeInUse`].
pub async fn send(
    opts: &Options,
    code: &Code,
    req: SendRequest,
    events: &dyn EventSink,
) -> Result<()> {
    send_with(opts, CodeChoice::Fixed(code), req, events).await
}

/// Like [`send`], with a code of the given style drawn for this send. The
/// code is announced with [`Event::Code`] once its room is reserved. While
/// nobody has connected, a code whose room turns out to be taken is replaced
/// by one with a different room, announced again with `changed` set if the
/// old one was already shown.
pub async fn send_with_new_code(
    opts: &Options,
    style: CodeStyle,
    req: SendRequest,
    events: &dyn EventSink,
) -> Result<()> {
    send_with(opts, CodeChoice::New(style), req, events).await
}

/// One handshake per code: a wrong guess spends the code, and the receiver
/// has to be given a new one.
async fn send_with(
    opts: &Options,
    choice: CodeChoice<'_>,
    req: SendRequest,
    events: &dyn EventSink,
) -> Result<()> {
    if req.is_empty() {
        return Err(Error::Input("nothing to send".into()));
    }
    // While it waits, a network for receivers that share none with this
    // device; the transfer stays on it if the receiver came that way.
    let mut hosted = None;
    let connect = async {
        let hosting = invite::host(opts, events);
        let waiting = transport::sender_connect(opts, choice, events);
        tokio::pin!(hosting, waiting);
        let mut hosting_done = false;
        let (stream, via, code) = loop {
            tokio::select! {
                r = &mut waiting => break r?,
                h = &mut hosting, if !hosting_done => {
                    hosting_done = true;
                    hosted = h;
                }
            }
        };
        let via = match &hosted {
            Some(h) => invite::on_link(via, &h.local_ips(), &h.info()),
            None => via,
        };
        events.emit(Event::Connected { via: via.clone() });
        open_link(stream, &code, Role::Sender, via).await
    };
    let link = unless_cancelled(&opts.cancel, connect).await;
    let (link, hosted) = match (link, hosted) {
        (Ok(link), Some(h)) if matches!(link.via(), Via::Direct { .. }) => (link, Some(h)),
        (link, h) => {
            if let Some(h) = h {
                let _ = timeout(invite::CLOSE_WITHIN, h.close()).await;
            }
            (link?, None)
        }
    };
    let Some(hosted) = hosted else {
        return send_session(link, req, opts, events).await;
    };
    // Already on a direct link: nothing to move to.
    let on_link = Options {
        direct: None,
        ..opts.clone()
    };
    let sent = send_session(link, req, &on_link, events).await;
    let _ = timeout(invite::CLOSE_WITHIN, hosted.close()).await;
    sent
}

/// Offer `req` over an authenticated link and send it once accepted. When
/// both sides support it and `opts` carries a provider, a direct Wi-Fi link
/// is raced to completion next to the transfer and the data moves onto it.
///
/// On a link with a time limit for the answer, nobody answering in time
/// cancels the offer with [`Error::NoAnswer`]. The limit is for the person:
/// a receiver that pings has decided, and gets as long as it needs to check
/// its partial files.
///
/// [`Options::cancel`] stops it at any point; see [`Cancel`].
pub async fn send_session(
    link: Link,
    req: SendRequest,
    opts: &Options,
    events: &dyn EventSink,
) -> Result<()> {
    if req.is_empty() {
        return Err(Error::Input("nothing to send".into()));
    }
    if let Some(peer) = link.peer() {
        events.emit(Event::Peer(peer.clone()));
    }
    let via = link.via().clone();
    let trust = link.trust();
    let peer_name = link.peer().map(|p| p.name.clone());
    let answer_within = link.answer_within();
    let (mut src, mut sink, exporter) = link.into_session();

    let features = features_for(opts);
    // Read once: the receiver plans from what the offer said, so this side
    // goes by the same, whatever changed while the receiver decided.
    let own = own_caps(opts);
    let offered = offer(
        &mut src,
        &mut sink,
        &req,
        features,
        own.clone(),
        answer_within,
    );
    let answered = unless_cancelled(&opts.cancel, offered).await;
    let (resume, peer_caps, agreed) = match answered {
        Ok(answer) => answer,
        Err(Error::Cancelled) => {
            // Nothing is agreed on a code link before the answer. Every
            // build that knows features knows `Cancel`, and one that
            // doesn't fails either way.
            sink.agree(sink.agreed() | Features::CANCEL);
            tell_cancelled(sink.links()).await;
            return Err(ended(Error::Cancelled));
        }
        Err(e) => return Err(ended(e)),
    };
    if resume.len() != req.files.len() {
        return Err(Error::protocol("accept does not match the offer"));
    }
    sink.agree(agreed);

    // The control side reads everything the receiver sends and hands the
    // file loop any direct link it sets up. Without a direct link it only
    // relays `Finished`, errors and cancellation.
    let (ctl_tx, ctl_rx) = mpsc::unbounded_channel();
    let (report_tx, report_rx) = mpsc::unbounded_channel();
    sink.steer(ctl_rx, report_tx, opts.timeouts.clone());
    let original_out = sink.outgoing();
    let original_frames = src.into_frames();

    let left = AtomicU64::new(0);
    let resumed: u64 = resume.iter().flatten().map(|r| r.offset).sum();
    tracing::info!(
        features = ?agreed,
        direct = direct_on(opts, agreed),
        files = req.files.len(),
        bytes = req.total_size(),
        resumed,
        "the receiver accepted"
    );
    let mut progress = Progress::new(events, req.files.iter().map(|f| f.size))
        .tracking(&left, req.total_size().saturating_sub(resumed));
    let network = DirectSession::default();
    let up = if direct_on(opts, agreed) {
        Some(Upgrade {
            side: Side::Sender,
            provider: opts.direct.clone().expect("a provider when direct is on"),
            timeouts: opts.timeouts.clone(),
            exporter,
            agreed,
            own: own.unwrap_or_default(),
            peer: peer_caps.unwrap_or_default(),
            trust,
            peer_name,
            original_via: via,
            left: &left,
            events,
            network: &network,
            answered: Default::default(),
            perms: Default::default(),
        })
    } else {
        None
    };

    let control = upgrade::run_sender(
        up.as_ref(),
        original_frames,
        original_out,
        ctl_tx,
        report_rx,
        agreed,
        events,
        &opts.timeouts,
    );
    let result = {
        let work = send_files(&mut sink, &req, resume, &mut progress);
        tokio::pin!(control, work);
        tokio::select! {
            biased;
            r = &mut work => r,
            never = &mut control => match never {},
            () = opts.cancel.cancelled() => Err(Error::Cancelled),
        }
    };
    // Said before the direct link comes down, which may be the one it goes on.
    match &result {
        Ok(()) => {}
        Err(Error::Cancelled) => tell_cancelled(sink.links()).await,
        // The receiver ended it, so it isn't listening.
        Err(Error::PeerCancelled(_) | Error::Remote(_)) => {}
        Err(e) => {
            // Best effort: tell the receiver why we stopped.
            let error = Msg::Error {
                message: e.to_string(),
            };
            let _ = timeout(TELL_WITHIN, async {
                sink.send_msg(&error).await?;
                sink.flush().await
            })
            .await;
        }
    }
    network.close(None).await;
    match result {
        Ok(()) => {
            events.emit(Event::Finished);
            Ok(())
        }
        Err(e) => Err(ended(e)),
    }
}

/// Offer `req` and wait for the answer: where the receiver's partial files
/// end, what it can do towards a direct link, and the features both use.
async fn offer(
    src: &mut FrameSource,
    sink: &mut FrameSink,
    req: &SendRequest,
    features: Features,
    own: Option<DirectCaps>,
    answer_within: Option<Duration>,
) -> Result<(Vec<Option<Resume>>, Option<DirectCaps>, Features)> {
    sink.send_msg(&Msg::Offer(req.offer(features, own))).await?;
    sink.flush().await?;
    let answer = match answer_within {
        None => src.next_msg().await?,
        Some(wait) => match timeout(wait, src.next_msg_or_ping()).await {
            Ok(Ok(Msg::Ping)) => src.next_msg().await?,
            Ok(answer) => answer?,
            Err(_) => {
                let _ = sink
                    .send_msg(&Msg::Cancel {
                        reason: "nobody answered".into(),
                    })
                    .await;
                let _ = sink.flush().await;
                return Err(Error::NoAnswer);
            }
        },
    };
    match answer {
        Msg::Accept {
            resume,
            features: echoed,
            direct,
        } => Ok((resume, direct, Features::from_names(&echoed) & features)),
        Msg::Decline { reason, .. } => Err(Error::Declined(reason)),
        Msg::Error { message } => Err(Error::Remote(message)),
        Msg::Cancel { reason } => Err(Error::peer_cancelled(&reason)),
        other => Err(other.unexpected()),
    }
}

/// How a transfer whose link is up ended, as its caller learns it, and in
/// the log.
fn ended(e: Error) -> Error {
    match &e {
        Error::Cancelled => tracing::info!("the transfer was cancelled here"),
        Error::PeerCancelled(reason) => {
            tracing::info!(reason = %reason, "the other side cancelled the transfer");
        }
        _ => {}
    }
    e.lost()
}

/// Where a file's bytes begin when it starts being sent.
enum StartMode {
    /// A fresh file, possibly resuming the receiver's matching partial.
    Fresh(Option<Resume>),
    /// Carrying on after a fallback, from an offset the receiver asked for.
    Resume(u64),
}

/// Send every file from `index` on, honouring a fallback that asks the
/// transfer to go back to an earlier point.
async fn send_files(
    sink: &mut FrameSink,
    req: &SendRequest,
    resume: Vec<Option<Resume>>,
    progress: &mut Progress<'_>,
) -> Result<()> {
    let n = req.files.len();
    let mut checkpoints = Checkpoints::default();
    let mut cp_index = usize::MAX;
    let mut index = 0usize;
    let mut mode = StartMode::Fresh(resume.first().cloned().flatten());
    loop {
        if index < n {
            if cp_index != index {
                checkpoints = Checkpoints::default();
                cp_index = index;
            }
            match send_one(
                sink,
                index,
                &req.files[index],
                mode,
                &mut checkpoints,
                progress,
            )
            .await
            {
                Ok(()) => {
                    index += 1;
                    mode = StartMode::Fresh(resume.get(index).cloned().flatten());
                }
                Err(Stop::Rewind(at)) => mode = rewind_to(at, &mut index),
                Err(Stop::Fail(e)) => return Err(e),
            }
        } else {
            match sink.send(&Msg::Done).await {
                Ok(()) => {}
                Err(Stop::Rewind(at)) => {
                    mode = rewind_to(at, &mut index);
                    continue;
                }
                Err(Stop::Fail(e)) => return Err(e),
            }
            match sink.finished().await {
                Ok(()) => return Ok(()),
                Err(Stop::Rewind(at)) => mode = rewind_to(at, &mut index),
                Err(Stop::Fail(e)) => return Err(e),
            }
        }
    }
}

/// Point `index` at where a fallback wants the transfer to carry on.
fn rewind_to(at: Position, index: &mut usize) -> StartMode {
    *index = at.index as usize;
    StartMode::Resume(at.offset)
}

/// Send one file from its chosen start to its `FileEnd`. `Stop::Rewind`
/// means the active link fell away and the transfer must go back.
async fn send_one(
    sink: &mut FrameSink,
    index: usize,
    item: &SendItem,
    mode: StartMode,
    checkpoints: &mut Checkpoints,
    progress: &mut Progress<'_>,
) -> std::result::Result<(), Stop> {
    let cannot_read =
        |e: io::Error| Stop::Fail(Error::Input(format!("cannot read {}: {e}", item.path)));
    let shorter = || {
        Stop::Fail(Error::Input(format!(
            "{} got shorter while it was being sent",
            item.path
        )))
    };
    let (mut file, mut hasher, mut offset, continuing) = match mode {
        StartMode::Fresh(resume) => {
            // Resume only if the receiver's partial matches our first bytes.
            let resumed = match resume.filter(|r| r.offset > 0 && r.offset <= item.size) {
                Some(r) => rewind(item, r.offset, checkpoints)
                    .await
                    .map_err(cannot_read)?
                    .filter(|(_, h)| h.finalize().to_hex().as_str() == r.hash)
                    .map(|(f, h)| (f, h, r.offset)),
                None => None,
            };
            match resumed {
                Some((f, h, off)) => (f, h, off, false),
                None => (
                    item.source.open().await.map_err(cannot_read)?,
                    blake3::Hasher::new(),
                    0,
                    false,
                ),
            }
        }
        StartMode::Resume(off) => {
            match rewind(item, off, checkpoints).await.map_err(cannot_read)? {
                Some((f, h)) => (f, h, off, true),
                None => return Err(shorter()),
            }
        }
    };

    if continuing {
        sink.send(&Msg::Continue {
            index: index as u32,
            offset,
        })
        .await?;
        progress.reposition(index, offset);
    } else {
        sink.send(&Msg::FileStart {
            index: index as u32,
            offset,
        })
        .await?;
        progress.file_start(index, &item.path, offset);
    }

    while offset < item.size {
        let want = (item.size - offset).min(CHUNK as u64) as usize;
        let mut buf = sink.buffer();
        buf.resize(want, 0);
        let n = file.read(&mut buf[..want]).await.map_err(cannot_read)?;
        if n == 0 {
            return Err(shorter());
        }
        buf.truncate(n);
        hasher.update(&buf);
        sink.send_data(
            Position {
                index: index as u32,
                offset,
            },
            buf,
        )
        .await?;
        let before = offset;
        offset += n as u64;
        if offset / CHECKPOINT_EVERY != before / CHECKPOINT_EVERY {
            checkpoints.record(offset, &hasher);
        }
        progress.advance(n as u64);
    }
    sink.send(&Msg::FileEnd {
        index: index as u32,
        hash: hasher.finalize().to_hex().to_string(),
    })
    .await?;
    progress.file_done(index, &item.path);
    Ok(())
}

/// Hasher states at recent offsets of the file being sent, so going back to
/// an earlier offset re-reads at most [`CHECKPOINT_EVERY`] bytes.
#[derive(Default)]
struct Checkpoints(VecDeque<(u64, blake3::Hasher)>);

impl Checkpoints {
    fn record(&mut self, offset: u64, hasher: &blake3::Hasher) {
        if self.0.len() == CHECKPOINTS {
            self.0.pop_front();
        }
        self.0.push_back((offset, hasher.clone()));
    }

    /// The latest checkpoint at or before `offset`, else the start of the file.
    fn before(&self, offset: u64) -> (u64, blake3::Hasher) {
        self.0
            .iter()
            .rev()
            .find(|(at, _)| *at <= offset)
            .cloned()
            .unwrap_or_default()
    }
}

/// Open `item` positioned at `offset`, with the hash of everything before
/// it. `None` if the file is now shorter than `offset`.
async fn rewind(
    item: &SendItem,
    offset: u64,
    checkpoints: &Checkpoints,
) -> io::Result<Option<(File, blake3::Hasher)>> {
    let (mut at, mut hasher) = checkpoints.before(offset);
    let mut file = item.source.open().await?;
    let mut buf = vec![0u8; CHUNK];
    if at > 0 && file.seek(SeekFrom::Start(at)).await.is_err() {
        // Not every source can seek (some Android providers hand out pipes),
        // so read up to the checkpoint instead.
        file = item.source.open().await?;
        let mut left = at;
        while left > 0 {
            let n = file
                .read(&mut buf[..left.min(CHUNK as u64) as usize])
                .await?;
            if n == 0 {
                return Ok(None);
            }
            left -= n as u64;
        }
    }
    while at < offset {
        let want = (offset - at).min(CHUNK as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            return Ok(None);
        }
        hasher.update(&buf[..n]);
        at += n as u64;
    }
    Ok(Some((file, hasher)))
}

// ---------------------------------------------------------------------------
// Receiving
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ReceiveOptions {
    pub out_dir: PathBuf,
    /// Replace existing files instead of saving as `name (1).ext`.
    pub overwrite: bool,
}

#[derive(Debug, Clone)]
pub struct ReceiveSummary {
    pub via: Via,
    pub files: Vec<PathBuf>,
    pub text: Option<String>,
    pub bytes: u64,
}

struct Target {
    dest: PathBuf,
    part: PathBuf,
    resume_offset: u64,
    hasher: Option<blake3::Hasher>,
    done: bool,
}

/// A transfer the receiver is asked about.
#[derive(Debug, Clone)]
pub struct Incoming {
    pub offer: Offer,
    /// The sending device, when the link authenticated a device rather than
    /// a code.
    pub peer: Option<PeerView>,
}

/// The receiver's answer. A plain `bool` converts to accepting or declining.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Decision {
    pub accept: bool,
    /// Remember the sending device once the transfer finishes.
    pub remember: bool,
    /// Decline, and don't let the sending device ask again.
    pub block: bool,
}

impl From<bool> for Decision {
    fn from(accept: bool) -> Self {
        Decision {
            accept,
            ..Decision::default()
        }
    }
}

/// Find the sender for `code`, show the offer to `decide`, and save the files.
pub async fn receive<F, Fut>(
    opts: &Options,
    code: &Code,
    ropts: &ReceiveOptions,
    events: &dyn EventSink,
    decide: F,
) -> Result<ReceiveSummary>
where
    F: FnOnce(Incoming) -> Fut,
    Fut: Future,
    Fut::Output: Into<Decision>,
{
    let connect = async {
        let (stream, via) = transport::receiver_connect(opts, code, events).await?;
        events.emit(Event::Connected { via: via.clone() });
        open_link(stream, code, Role::Receiver, via).await
    };
    let link = unless_cancelled(&opts.cancel, connect).await?;
    receive_session(link, ropts, opts, events, decide).await
}

/// Like [`receive`], for a code scanned from a QR code that also offered the
/// sender's own network ([`direct::read_qr`](crate::direct::read_qr)). With
/// a direct-link provider in `opts`, this device joins that network first
/// and the transfer runs over it; if it can't, the code is used as always.
pub async fn receive_invited<F, Fut>(
    opts: &Options,
    code: &Code,
    invite: &Invite,
    ropts: &ReceiveOptions,
    events: &dyn EventSink,
    decide: F,
) -> Result<ReceiveSummary>
where
    F: FnOnce(Incoming) -> Fut,
    Fut: Future,
    Fut::Output: Into<Decision>,
{
    let Some(joined) = unless_cancelled(&opts.cancel, async {
        Ok(invite::join(opts, invite, Side::Sender, events).await)
    })
    .await?
    else {
        return receive(opts, code, ropts, events, decide).await;
    };
    // Already on a direct link, and the sender takes a moment to answer on
    // a network that just came up.
    let on_link = Options {
        direct: None,
        lan_search: opts.lan_search.max(JOINED_SEARCH),
        ..opts.clone()
    };
    let (local, info) = (joined.local_ips(), joined.info());
    let connect = async {
        let (stream, via) = transport::receiver_connect(&on_link, code, events).await?;
        let via = invite::on_link(via, &local, &info);
        events.emit(Event::Connected { via: via.clone() });
        open_link(stream, code, Role::Receiver, via).await
    };
    let link = unless_cancelled(&opts.cancel, connect).await;
    let received = match link {
        Ok(link) if matches!(link.via(), Via::Direct { .. }) => {
            receive_session(link, ropts, &on_link, events, decide).await
        }
        // Found some other way: leave the network, and the transfer may
        // still move to a direct link as usual.
        Ok(link) => {
            let _ = timeout(invite::CLOSE_WITHIN, joined.close()).await;
            return receive_session(link, ropts, opts, events, decide).await;
        }
        Err(e) => Err(e),
    };
    let _ = timeout(invite::CLOSE_WITHIN, joined.close()).await;
    received
}

/// How long a receiver that just joined the sender's network looks for it there.
const JOINED_SEARCH: Duration = Duration::from_secs(5);

/// Read the offer from an authenticated link, ask `decide` about it, and save
/// the files. If the sender cancels or goes away before `decide` answers, the
/// question is dropped and [`Event::Cancelled`] emitted.
///
/// [`Options::cancel`] stops it at any point; see [`Cancel`].
pub async fn receive_session<F, Fut>(
    link: Link,
    ropts: &ReceiveOptions,
    opts: &Options,
    events: &dyn EventSink,
    decide: F,
) -> Result<ReceiveSummary>
where
    F: FnOnce(Incoming) -> Fut,
    Fut: Future,
    Fut::Output: Into<Decision>,
{
    let via = link.via().clone();
    let peer = link.peer().cloned();
    let peer_name = peer.as_ref().map(|p| p.name.clone());
    if let Some(p) = &peer {
        events.emit(Event::Peer(p.clone()));
    }
    let trust = link.trust();
    let (mut rx, mut tx, exporter) = link.into_session();
    let offered = async {
        match rx.next_msg().await? {
            Msg::Offer(o) => Ok(o),
            Msg::Cancel { reason } => Err(Error::peer_cancelled(&reason)),
            other => Err(other.unexpected()),
        }
    };
    let offered = unless_cancelled(&opts.cancel, offered).await;
    let offer = match offered {
        Ok(offer) => offer,
        Err(Error::Cancelled) => {
            tell_cancelled(rx.links()).await;
            return Err(ended(Error::Cancelled));
        }
        Err(e) => return Err(ended(e)),
    };

    // Validate every path before the user sees anything.
    let rel = match plan_paths(&offer) {
        Ok(r) => r,
        Err(e) => {
            let _ = tx
                .send_msg(&Msg::Decline {
                    reason: e.to_string(),
                    busy: false,
                })
                .await;
            let _ = tx.flush().await;
            return Err(e);
        }
    };

    let incoming = Incoming {
        offer: offer.clone(),
        peer,
    };
    let decided = decide_unless_cancelled(&mut rx, decide(incoming), events, &opts.cancel).await;
    let decision = match decided {
        Ok(decision) => decision,
        Err(Error::Cancelled) => {
            give_up(&mut tx, &offer).await;
            return Err(ended(Error::Cancelled));
        }
        Err(e) => return Err(ended(e)),
    };
    if !decision.accept || decision.block {
        tx.send_msg(&Msg::Decline {
            reason: String::new(),
            busy: false,
        })
        .await?;
        tx.flush().await?;
        return Err(Error::Declined("you declined it".into()));
    }

    let accepting = async {
        // Hashing partial files can take a while; a sender waiting a limited
        // time for the answer hears that there is one.
        if tx.agreed().contains(Features::CANCEL) {
            tx.send_msg(&Msg::Ping).await?;
            tx.flush().await?;
        }
        let agreed = Features::from_names(&offer.features) & features_for(opts);
        let preparing = prepare_targets(&offer, &rel.0, ropts);
        let (targets, resume) = unless_withdrawn(&mut rx, preparing).await?;
        // Only a sender that can set up a direct link hears this device's
        // settings, read once so both sides go by the same.
        let own = own_caps(opts);
        tx.send_msg(&Msg::Accept {
            resume,
            features: agreed.names(),
            direct: own.clone().filter(|_| agreed.contains(Features::DIRECT)),
        })
        .await?;
        tx.flush().await?;
        tx.agree(agreed);
        Ok((targets, agreed, own))
    };
    let accepted = unless_cancelled(&opts.cancel, accepting).await;
    let (mut targets, agreed, own) = match accepted {
        Ok(accepted) => accepted,
        Err(Error::Cancelled) => {
            give_up(&mut tx, &offer).await;
            return Err(ended(Error::Cancelled));
        }
        Err(e) => return Err(ended(e)),
    };
    tracing::info!(
        features = ?agreed,
        direct = direct_on(opts, agreed),
        files = offer.files.len(),
        bytes = offer.total_size(),
        "accepted the offer"
    );
    for d in &rel.1 {
        tokio::fs::create_dir_all(ropts.out_dir.join(d)).await?;
    }

    let remaining = offer
        .files
        .iter()
        .zip(&targets)
        .map(|(f, t)| f.size.saturating_sub(t.resume_offset))
        .sum();
    let left = AtomicU64::new(0);
    let mut progress =
        Progress::new(events, offer.files.iter().map(|f| f.size)).tracking(&left, remaining);
    let network = DirectSession::default();
    let direct = direct_on(opts, agreed);
    let result = if direct {
        let up = Upgrade {
            side: Side::Receiver,
            provider: opts.direct.clone().expect("a provider when direct is on"),
            timeouts: opts.timeouts.clone(),
            exporter,
            agreed,
            own: own.unwrap_or_default(),
            peer: offer.direct.clone().unwrap_or_default(),
            trust,
            peer_name: peer_name.clone(),
            original_via: via.clone(),
            left: &left,
            events,
            network: &network,
            answered: Default::default(),
            perms: Default::default(),
        };
        let (ready_tx, ready_rx) = mpsc::unbounded_channel();
        let (report_tx, report_rx) = mpsc::unbounded_channel();
        rx.watch(ready_rx, report_tx, opts.timeouts.clone());
        let start = Start {
            original_out: tx.outgoing(),
            ready: ready_tx,
            reports: report_rx,
        };
        let control = upgrade::run_receiver(&up, start);
        let work = receive_files(&mut rx, &offer, &mut targets, &mut progress);
        tokio::pin!(control, work);
        tokio::select! {
            biased;
            r = &mut work => r,
            never = &mut control => match never {},
            () = opts.cancel.cancelled() => Err(Error::Cancelled),
        }
    } else {
        let work = receive_files(&mut rx, &offer, &mut targets, &mut progress);
        unless_cancelled(&opts.cancel, work).await
    };
    let result = match result {
        Ok(()) if direct => rx.finish().await,
        Ok(()) => {
            async {
                tx.send_msg(&Msg::Finished).await?;
                tx.flush().await
            }
            .await
        }
        // Said before the direct link comes down, which may be the one it
        // goes on.
        Err(Error::Cancelled) => {
            let mut links = rx.links();
            links.push(tx.outgoing());
            tell_cancelled(links).await;
            Err(Error::Cancelled)
        }
        Err(e) => Err(e),
    };
    network.close(None).await;
    result.map_err(ended)?;

    events.emit(Event::Finished);
    Ok(ReceiveSummary {
        via,
        bytes: offer.total_size(),
        files: targets.into_iter().map(|t| t.dest).collect(),
        text: offer.text,
    })
}

/// Read file starts and data from the active link until `Done`, switching
/// links underneath as the sender asks.
async fn receive_files(
    rx: &mut FrameSource,
    offer: &Offer,
    targets: &mut [Target],
    progress: &mut Progress<'_>,
) -> Result<()> {
    let mut next = 0u32;
    loop {
        match rx.next(Place::Between { next }).await? {
            Inbound::Msg(Msg::FileStart { index, offset }) => {
                let i = index as usize;
                let (Some(meta), Some(target)) = (offer.files.get(i), targets.get_mut(i)) else {
                    return Err(Error::protocol("file index out of range"));
                };
                receive_file(rx, i, meta, target, offset, progress).await?;
                next = index + 1;
            }
            Inbound::Msg(Msg::Done) => break,
            Inbound::Msg(Msg::Error { message }) => return Err(Error::Remote(message)),
            Inbound::Msg(Msg::Cancel { reason }) => return Err(Error::peer_cancelled(&reason)),
            Inbound::Msg(other) => return Err(other.unexpected()),
            Inbound::Data(_) => return Err(Error::protocol("data arrived before a file started")),
        }
    }
    if targets.iter().any(|t| !t.done) {
        return Err(Error::protocol("sender finished before sending every file"));
    }
    Ok(())
}

/// Wait for the receiver's decision while still listening to the sender, so
/// a sender that cancels or disappears withdraws the question. `cancel`
/// withdraws it here.
async fn decide_unless_cancelled<Fut>(
    rx: &mut FrameSource,
    decision: Fut,
    events: &dyn EventSink,
    cancel: &Cancel,
) -> Result<Decision>
where
    Fut: Future,
    Fut::Output: Into<Decision>,
{
    tokio::pin!(decision);
    let err = tokio::select! {
        biased;
        d = &mut decision => return Ok(d.into()),
        () = cancel.cancelled() => return Err(Error::Cancelled),
        heard = rx.next_msg() => withdrawn(heard),
    };
    events.emit(Event::Cancelled);
    Err(err)
}

/// `fut`, unless the sender gives up first. Only while it waits for the
/// answer, when all it may still send is why it stopped.
async fn unless_withdrawn<T>(
    rx: &mut FrameSource,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        // First, so no answer goes to a sender that stopped waiting for it.
        heard = rx.next_msg() => Err(withdrawn(heard)),
        r = fut => r,
    }
}

/// Why a sender waiting for the answer stopped, from what it sent.
fn withdrawn(heard: Result<Msg>) -> Error {
    match heard {
        Ok(Msg::Cancel { reason }) => Error::peer_cancelled(&reason),
        Ok(Msg::Error { message }) => Error::Remote(message),
        Ok(other) => other.unexpected(),
        // A sender that closed the connection, cleanly or not: a process
        // that exits on Windows resets its sockets instead.
        Err(Error::Io(e)) if broke(&e) => Error::PeerCancelled(String::new()),
        Err(e) => e,
    }
}

/// Tell a sender still waiting for the answer that this side gave up: with
/// `Cancel` when it understands that, else by declining.
async fn give_up(tx: &mut FrameSink, offer: &Offer) {
    if Features::from_names(&offer.features).contains(Features::CANCEL) {
        tx.agree(tx.agreed() | Features::CANCEL);
        tell_cancelled(vec![tx.outgoing()]).await;
        return;
    }
    tracing::info!("cancelled here; declining the offer");
    let decline = Msg::Decline {
        reason: String::new(),
        busy: false,
    };
    let _ = timeout(TELL_WITHIN, async {
        tx.send_msg(&decline).await?;
        tx.flush().await
    })
    .await;
}

/// Sanitised relative paths for the files and empty directories of an offer.
fn plan_paths(offer: &Offer) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let mut seen = HashSet::new();
    let mut files = Vec::with_capacity(offer.files.len());
    for f in &offer.files {
        let p = sanitize_rel_path(&f.path)?;
        if !seen.insert(p.clone()) {
            return Err(Error::protocol(format!("duplicate path {:?}", f.path)));
        }
        files.push(p);
    }
    let dirs = offer
        .dirs
        .iter()
        .map(|d| sanitize_rel_path(d))
        .collect::<Result<_>>()?;
    Ok((files, dirs))
}

async fn prepare_targets(
    offer: &Offer,
    rel: &[PathBuf],
    ropts: &ReceiveOptions,
) -> Result<(Vec<Target>, Vec<Option<Resume>>)> {
    let mut targets = Vec::with_capacity(rel.len());
    let mut resume = Vec::with_capacity(rel.len());
    for (meta, rel) in offer.files.iter().zip(rel) {
        let mut dest = ropts.out_dir.join(rel);
        if !ropts.overwrite && tokio::fs::try_exists(&dest).await.unwrap_or(false) {
            dest = unique_path(&dest);
        }
        let part = part_path(&dest);
        let mut target = Target {
            dest,
            part,
            resume_offset: 0,
            hasher: None,
            done: false,
        };
        let mut point = None;
        if let Ok(m) = tokio::fs::metadata(&target.part).await
            && m.is_file()
            && m.len() > 0
            && m.len() <= meta.size
        {
            let hasher = hash_file(&target.part).await?;
            point = Some(Resume {
                offset: m.len(),
                hash: hasher.finalize().to_hex().to_string(),
            });
            target.resume_offset = m.len();
            target.hasher = Some(hasher);
        }
        targets.push(target);
        resume.push(point);
    }
    Ok((targets, resume))
}

async fn hash_file(path: &Path) -> io::Result<blake3::Hasher> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(std::fs::File::open(path)?)?;
        Ok(hasher)
    })
    .await
    .map_err(io::Error::other)?
}

async fn receive_file(
    rx: &mut FrameSource,
    index: usize,
    meta: &FileMeta,
    t: &mut Target,
    offset: u64,
    progress: &mut Progress<'_>,
) -> Result<()> {
    if let Some(parent) = t.part.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let (file, mut hasher) = if offset > 0 {
        if offset != t.resume_offset {
            return Err(Error::protocol(
                "sender resumed at an offset we did not offer",
            ));
        }
        let f = OpenOptions::new().append(true).open(&t.part).await?;
        (f, t.hasher.take().unwrap_or_default())
    } else {
        (File::create(&t.part).await?, blake3::Hasher::new())
    };
    let mut out = BufWriter::with_capacity(1 << 20, file);
    progress.file_start(index, &meta.path, offset);

    let hash = match write_file_data(rx, index, meta, &mut out, &mut hasher, offset, progress).await
    {
        Ok(hash) => hash,
        Err(e) => {
            // Keep everything that arrived, so sending again resumes after it.
            let _ = out.flush().await;
            return Err(e);
        }
    };
    out.flush().await?;
    let file = out.into_inner();
    file.sync_all().await?;
    drop(file);
    if hasher.finalize().to_hex().as_str() != hash {
        let _ = tokio::fs::remove_file(&t.part).await;
        return Err(Error::HashMismatch(meta.path.clone()));
    }
    tokio::fs::rename(&t.part, &t.dest).await?;
    t.done = true;
    progress.file_done(index, &meta.path);
    Ok(())
}

/// Write file `index`'s data from `offset` on, up to its `FileEnd`, and
/// return the hash the sender announced there. The link may change under us;
/// [`FrameSource::next`] hides that, and `got` keeps the receiver's place so
/// a fallback resumes exactly where it left off (I5).
async fn write_file_data(
    rx: &mut FrameSource,
    index: usize,
    meta: &FileMeta,
    out: &mut BufWriter<File>,
    hasher: &mut blake3::Hasher,
    offset: u64,
    progress: &mut Progress<'_>,
) -> Result<String> {
    let mut got = offset;
    loop {
        let place = Place::File {
            index: index as u32,
            got,
        };
        match rx.next(place).await? {
            Inbound::Data(frame) => {
                let data = frame.payload();
                got += data.len() as u64;
                if got > meta.size {
                    return Err(Error::protocol(format!(
                        "{} is larger than announced",
                        meta.path
                    )));
                }
                hasher.update(data);
                out.write_all(data).await?;
                let n = data.len() as u64;
                // Free the read-ahead budget before waiting for the next frame.
                drop(frame);
                progress.advance(n);
            }
            Inbound::Msg(Msg::FileEnd { index: i, hash }) if i as usize == index => {
                if got != meta.size {
                    return Err(Error::protocol(format!("{} ended early", meta.path)));
                }
                return Ok(hash);
            }
            Inbound::Msg(Msg::Error { message }) => return Err(Error::Remote(message)),
            Inbound::Msg(Msg::Cancel { reason }) => return Err(Error::peer_cancelled(&reason)),
            Inbound::Msg(other) => return Err(other.unexpected()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn reposition_never_double_counts() {
        let progress_events = Mutex::new(Vec::new());
        let sink = |e: Event| {
            if let Event::Progress { done, .. } = e {
                progress_events.lock().unwrap().push(done);
            }
        };
        let mut p = Progress::new(&sink, [100, 50]);
        assert_eq!(p.total, 150);

        p.file_start(0, "a", 0);
        p.advance(60);
        assert_eq!(p.done, 60);
        p.reposition(0, 20);
        assert_eq!((p.done, p.file_done), (20, 20));
        p.advance(80);
        p.file_done(0, "a");
        assert_eq!(p.done, 100);

        p.file_start(1, "b", 10);
        assert_eq!((p.done, p.file_done, p.file_size), (110, 10, 50));
        p.advance(20);
        // Back into the previous file.
        p.reposition(0, 90);
        assert_eq!(
            (p.index, p.done, p.file_done, p.file_size),
            (0, 90, 90, 100)
        );
        p.advance(10);
        p.file_done(0, "a");
        p.file_start(1, "b", 0);
        p.advance(50);
        p.file_done(1, "b");
        assert_eq!(p.done, p.total);

        let seen = progress_events.into_inner().unwrap();
        assert!(seen.iter().all(|&d| d <= 150), "{seen:?}");
        assert_eq!(seen.last(), Some(&150));
    }

    #[tokio::test]
    async fn rewinds_from_the_nearest_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.bin");
        let data: Vec<u8> = (0..700_000u32).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let item = SendItem {
            path: "f.bin".into(),
            size: data.len() as u64,
            source: Source::Path(path.clone()),
        };
        let hash_of = |n: usize| blake3::hash(&data[..n]);

        let mut cps = Checkpoints::default();
        for at in [100_000, 200_000, 300_000, 400_000, 500_000] {
            let mut h = blake3::Hasher::new();
            h.update(&data[..at]);
            cps.record(at as u64, &h);
        }
        // Only the last four are kept.
        assert_eq!(cps.before(150_000).0, 0);
        assert_eq!(cps.before(250_000).0, 200_000);
        assert_eq!(cps.before(500_000).0, 500_000);

        for at in [0, 1, 150_000, 333_333, 500_000, 700_000] {
            let (mut file, hasher) = rewind(&item, at as u64, &cps).await.unwrap().unwrap();
            assert_eq!(hasher.finalize(), hash_of(at), "at {at}");
            let mut rest = Vec::new();
            file.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, data[at..], "at {at}");
        }
        assert!(rewind(&item, 700_001, &cps).await.unwrap().is_none());
    }
}
