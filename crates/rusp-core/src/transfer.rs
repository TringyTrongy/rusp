//! The send and receive state machines.

use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter};

use crate::code::Code;
use crate::crypto::{Role, SecureChannel};
use crate::error::{Error, Result};
use crate::events::{Event, EventSink, Via};
use crate::protocol::{FileMeta, KIND_DATA, KIND_MSG, Msg, Offer, PROTOCOL_VERSION, Resume};
use crate::transport::{self, Options};
use crate::util::{part_path, sanitize_rel_path, unique_path};

const CHUNK: usize = 128 << 10;
const PROGRESS_EVERY: Duration = Duration::from_millis(80);

type Opener = Arc<dyn Fn() -> io::Result<std::fs::File> + Send + Sync>;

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

    fn offer(&self) -> Offer {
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
        }
    }
}

struct Progress<'a> {
    events: &'a dyn EventSink,
    total: u64,
    done: u64,
    index: usize,
    file_done: u64,
    file_size: u64,
    last: Instant,
}

impl<'a> Progress<'a> {
    fn new(events: &'a dyn EventSink, files: usize, total: u64) -> Self {
        events.emit(Event::Started { files, total });
        Self {
            events,
            total,
            done: 0,
            index: 0,
            file_done: 0,
            file_size: 0,
            last: Instant::now(),
        }
    }

    fn file_start(&mut self, index: usize, path: &str, size: u64, offset: u64) {
        self.index = index;
        self.file_size = size;
        self.file_done = offset;
        self.done += offset;
        self.events.emit(Event::FileStarted {
            index,
            path: path.into(),
            size,
            offset,
        });
        self.emit();
    }

    fn advance(&mut self, n: u64) {
        self.done += n;
        self.file_done += n;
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

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

/// Wait for the receiver, then send everything in `req`.
pub async fn send(
    opts: &Options,
    code: &Code,
    req: SendRequest,
    events: &dyn EventSink,
) -> Result<()> {
    if req.is_empty() {
        return Err(Error::Input("nothing to send".into()));
    }
    let (stream, via) = transport::sender_connect(opts, code, events).await?;
    events.emit(Event::Connected { via });
    send_over(stream, code, req, events).await
}

/// Like [`send`], with a freshly generated six-digit code that `show_code`
/// displays before waiting. Six-digit codes share 100 rooms, so when another
/// sender already holds the room on the relay, a new code is picked and shown.
pub async fn send_with_new_code(
    opts: &Options,
    req: SendRequest,
    events: &dyn EventSink,
    show_code: &(dyn Fn(&Code) + Send + Sync),
) -> Result<()> {
    const ATTEMPTS: usize = 8;
    if req.is_empty() {
        return Err(Error::Input("nothing to send".into()));
    }
    let mut attempt = 0;
    loop {
        attempt += 1;
        let code = Code::generate();
        show_code(&code);
        match transport::sender_connect(opts, &code, events).await {
            Ok((stream, via)) => {
                events.emit(Event::Connected { via });
                return send_over(stream, &code, req, events).await;
            }
            Err(Error::RoomBusy) if attempt < ATTEMPTS => continue,
            Err(e) => return Err(e),
        }
    }
}

async fn send_over<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    code: &Code,
    req: SendRequest,
    events: &dyn EventSink,
) -> Result<()> {
    let mut ch = SecureChannel::handshake(stream, code, Role::Sender).await?;
    ch.send_msg(&Msg::Offer(req.offer())).await?;
    ch.flush().await?;
    let resume = match ch.recv_msg().await? {
        Msg::Accept { resume } => resume,
        Msg::Decline { reason } => return Err(Error::Declined(reason)),
        Msg::Error { message } => return Err(Error::Remote(message)),
        other => return Err(other.unexpected()),
    };
    if resume.len() != req.files.len() {
        return Err(Error::protocol("accept does not match the offer"));
    }

    let mut progress = Progress::new(events, req.files.len(), req.total_size());
    for (index, (item, resume)) in req.files.iter().zip(resume).enumerate() {
        if let Err(e) = send_file(&mut ch, index, item, resume, &mut progress).await {
            // Best effort: tell the receiver why we stopped.
            let _ = ch
                .send_msg(&Msg::Error {
                    message: e.to_string(),
                })
                .await;
            let _ = ch.flush().await;
            return Err(e);
        }
    }
    ch.send_msg(&Msg::Done).await?;
    ch.flush().await?;
    match ch.recv_msg().await? {
        Msg::Finished => {}
        Msg::Error { message } => return Err(Error::Remote(message)),
        other => return Err(other.unexpected()),
    }
    events.emit(Event::Finished);
    Ok(())
}

async fn send_file<S: AsyncRead + AsyncWrite + Unpin>(
    ch: &mut SecureChannel<S>,
    index: usize,
    item: &SendItem,
    resume: Option<Resume>,
    progress: &mut Progress<'_>,
) -> Result<()> {
    let cannot_read = |e: io::Error| Error::Input(format!("cannot read {}: {e}", item.path));
    let mut file = item.source.open().await.map_err(cannot_read)?;
    let mut buf = vec![0u8; CHUNK];
    let mut hasher = blake3::Hasher::new();
    let mut offset = 0;

    // Resume only if the receiver's partial file matches our first bytes.
    if let Some(r) = resume.filter(|r| r.offset > 0 && r.offset <= item.size) {
        let mut left = r.offset;
        while left > 0 {
            let want = left.min(CHUNK as u64) as usize;
            let n = file.read(&mut buf[..want]).await.map_err(cannot_read)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            left -= n as u64;
        }
        if left == 0 && hasher.finalize().to_hex().as_str() == r.hash {
            offset = r.offset;
        } else {
            file = item.source.open().await.map_err(cannot_read)?;
            hasher = blake3::Hasher::new();
        }
    }

    ch.send_msg(&Msg::FileStart {
        index: index as u32,
        offset,
    })
    .await?;
    progress.file_start(index, &item.path, item.size, offset);
    let mut remaining = item.size - offset;
    while remaining > 0 {
        let want = remaining.min(CHUNK as u64) as usize;
        let n = file.read(&mut buf[..want]).await.map_err(cannot_read)?;
        if n == 0 {
            return Err(Error::Input(format!(
                "{} got shorter while it was being sent",
                item.path
            )));
        }
        hasher.update(&buf[..n]);
        ch.send_frame(KIND_DATA, &buf[..n]).await?;
        remaining -= n as u64;
        progress.advance(n as u64);
    }
    ch.send_msg(&Msg::FileEnd {
        index: index as u32,
        hash: hasher.finalize().to_hex().to_string(),
    })
    .await?;
    progress.file_done(index, &item.path);
    Ok(())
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

/// Find the sender for `code`, show the offer to `decide`, and save the files.
pub async fn receive<F, Fut>(
    opts: &Options,
    code: &Code,
    ropts: &ReceiveOptions,
    events: &dyn EventSink,
    decide: F,
) -> Result<ReceiveSummary>
where
    F: FnOnce(Offer) -> Fut,
    Fut: Future<Output = bool>,
{
    let (stream, via) = transport::receiver_connect(opts, code, events).await?;
    events.emit(Event::Connected { via: via.clone() });
    receive_over(stream, via, code, ropts, events, decide).await
}

async fn receive_over<S, F, Fut>(
    stream: S,
    via: Via,
    code: &Code,
    ropts: &ReceiveOptions,
    events: &dyn EventSink,
    decide: F,
) -> Result<ReceiveSummary>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(Offer) -> Fut,
    Fut: Future<Output = bool>,
{
    let mut ch = SecureChannel::handshake(stream, code, Role::Receiver).await?;
    let offer = match ch.recv_msg().await? {
        Msg::Offer(o) => o,
        other => return Err(other.unexpected()),
    };

    // Validate every path before the user sees anything.
    let rel = match plan_paths(&offer) {
        Ok(r) => r,
        Err(e) => {
            let _ = ch
                .send_msg(&Msg::Decline {
                    reason: e.to_string(),
                })
                .await;
            let _ = ch.flush().await;
            return Err(e);
        }
    };

    if !decide(offer.clone()).await {
        ch.send_msg(&Msg::Decline {
            reason: String::new(),
        })
        .await?;
        ch.flush().await?;
        return Err(Error::Declined("you declined it".into()));
    }

    let (mut targets, resume) = prepare_targets(&offer, &rel.0, ropts).await?;
    ch.send_msg(&Msg::Accept { resume }).await?;
    ch.flush().await?;
    for d in &rel.1 {
        tokio::fs::create_dir_all(ropts.out_dir.join(d)).await?;
    }

    let mut progress = Progress::new(events, offer.files.len(), offer.total_size());
    loop {
        match ch.recv_msg().await? {
            Msg::FileStart { index, offset } => {
                let i = index as usize;
                let (Some(meta), Some(target)) = (offer.files.get(i), targets.get_mut(i)) else {
                    return Err(Error::protocol("file index out of range"));
                };
                receive_file(&mut ch, i, meta, target, offset, &mut progress).await?;
            }
            Msg::Done => break,
            Msg::Error { message } => return Err(Error::Remote(message)),
            other => return Err(other.unexpected()),
        }
    }
    if targets.iter().any(|t| !t.done) {
        return Err(Error::protocol("sender finished before sending every file"));
    }
    ch.send_msg(&Msg::Finished).await?;
    ch.flush().await?;
    events.emit(Event::Finished);
    Ok(ReceiveSummary {
        via,
        bytes: offer.total_size(),
        files: targets.into_iter().map(|t| t.dest).collect(),
        text: offer.text,
    })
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

async fn receive_file<S: AsyncRead + AsyncWrite + Unpin>(
    ch: &mut SecureChannel<S>,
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
    progress.file_start(index, &meta.path, meta.size, offset);

    let mut got = offset;
    loop {
        let (kind, payload) = ch.recv_frame().await?;
        match kind {
            KIND_DATA => {
                got += payload.len() as u64;
                if got > meta.size {
                    return Err(Error::protocol(format!(
                        "{} is larger than announced",
                        meta.path
                    )));
                }
                hasher.update(payload);
                out.write_all(payload).await?;
                progress.advance(payload.len() as u64);
            }
            KIND_MSG => match Msg::decode(payload)? {
                Msg::FileEnd { index: i, hash } if i as usize == index => {
                    if got != meta.size {
                        return Err(Error::protocol(format!("{} ended early", meta.path)));
                    }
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
                    return Ok(());
                }
                Msg::Error { message } => return Err(Error::Remote(message)),
                other => return Err(other.unexpected()),
            },
            _ => return Err(Error::protocol("unknown frame kind")),
        }
    }
}
