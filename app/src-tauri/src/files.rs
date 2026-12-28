//! File browsing and transfer. Each operation has its own stream, opened by the
//! viewer. The computer being accessed decides what is allowed.
//!
//! `root` confines every path to one folder (used by the simulation). Without
//! it, anything the logged-in user can reach is available, as with any remote
//! desktop's file manager.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const MAX_REQUEST: usize = 64 << 10;
const MAX_REPLY: usize = 4 << 20;
const MAX_ENTRIES: usize = 5000;
const CHUNK: usize = 64 << 10;
/// A transfer that makes no progress for this long is abandoned.
const IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    List {
        path: Option<String>,
    },
    Get {
        path: String,
    },
    Put {
        dir: String,
        name: String,
        size: u64,
    },
    MakeDir {
        dir: String,
        name: String,
    },
    Rename {
        path: String,
        name: String,
    },
    Delete {
        path: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Reply {
    Listing(Listing),
    File { size: u64 },
    Ready,
    Saved { name: String },
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Listing {
    pub path: String,
    pub parent: Option<String>,
    pub entries: Vec<Entry>,
    /// Left out: names starting with a dot, entries past the limit, and ones
    /// that could not be read.
    #[serde(default)]
    pub hidden: usize,
    #[serde(default)]
    pub over_limit: usize,
    #[serde(default)]
    pub unreadable: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub path: String,
    pub dir: bool,
    pub size: u64,
    /// When it was last changed, in Unix seconds; 0 if unknown.
    #[serde(default)]
    pub modified: u64,
}

async fn write<T: Serialize>(send: &mut SendStream, message: &T) -> Result<(), String> {
    let body = serde_json::to_vec(message).map_err(|e| e.to_string())?;
    send.write_all(&(body.len() as u32).to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    send.write_all(&body).await.map_err(|e| e.to_string())
}

async fn read<T: DeserializeOwned>(recv: &mut RecvStream, max: usize) -> Result<T, String> {
    let lost = |_| "The connection dropped.".to_string();
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await.map_err(lost)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err("Message too large.".into());
    }
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body).await.map_err(lost)?;
    serde_json::from_slice(&body).map_err(|_| "Unreadable message.".to_string())
}

/// What a transfer says when the person stopped it.
pub const CANCELLED: &str = "Cancelled.";

/// Who is told how a copy is going (file name, bytes done, bytes in all), and
/// how to stop it.
pub struct Job<'a> {
    pub progress: &'a (dyn Fn(&str, u64, u64) + Send + Sync),
    pub cancel: CancellationToken,
}

impl Job<'static> {
    /// Nothing to report and nobody to stop it.
    pub fn quiet() -> Self {
        Job {
            progress: &|_, _, _| {},
            cancel: CancellationToken::new(),
        }
    }
}

/// A file name that cannot escape its folder.
pub fn safe_name(name: &str) -> Result<&str, String> {
    let plain = !name.is_empty()
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
        && !(cfg!(windows) && name.contains(':'));
    plain
        .then_some(name)
        .ok_or_else(|| "That file name is not allowed.".to_string())
}

fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// The real path behind `path`, refused if it leaves `root`.
async fn resolve(root: Option<&Path>, path: Option<&str>) -> Result<PathBuf, String> {
    let wanted = match path {
        Some(p) => PathBuf::from(p),
        None => root.map(Path::to_path_buf).unwrap_or_else(home),
    };
    if !wanted.is_absolute() {
        return Err("Use a full path.".into());
    }
    let real = fs::canonicalize(&wanted).await.map_err(plain)?;
    if let Some(root) = root {
        let root = fs::canonicalize(root).await.map_err(plain)?;
        if !real.starts_with(&root) {
            return Err("That folder is not shared.".into());
        }
    }
    Ok(real)
}

fn plain(e: io::Error) -> String {
    match e.kind() {
        io::ErrorKind::NotFound => "That file or folder no longer exists.".into(),
        io::ErrorKind::PermissionDenied => "Access to that is not permitted.".into(),
        io::ErrorKind::StorageFull => "The disk is full.".into(),
        _ => e.to_string(),
    }
}

pub async fn list(root: Option<&Path>, path: Option<&str>) -> Result<Listing, String> {
    let dir = resolve(root, path).await?;
    let mut reader = fs::read_dir(&dir).await.map_err(plain)?;
    let mut entries = Vec::new();
    let (mut hidden, mut over_limit, mut unreadable) = (0, 0, 0);
    while let Some(entry) = reader.next_entry().await.map_err(plain)? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            hidden += 1;
            continue;
        }
        if entries.len() == MAX_ENTRIES {
            over_limit += 1;
            continue;
        }
        // Follows links; unreadable entries are left out.
        let Ok(meta) = fs::metadata(entry.path()).await else {
            unreadable += 1;
            continue;
        };
        entries.push(Entry {
            path: entry.path().to_string_lossy().into_owned(),
            name,
            dir: meta.is_dir(),
            size: if meta.is_dir() { 0 } else { meta.len() },
            modified: meta
                .modified()
                .ok()
                .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |since| since.as_secs()),
        });
    }
    entries.sort_by_key(|e| (!e.dir, e.name.to_lowercase()));
    let top = match root {
        Some(root) => fs::canonicalize(root).await.is_ok_and(|r| r == dir),
        None => false,
    };
    Ok(Listing {
        parent: dir
            .parent()
            .filter(|_| !top)
            .map(|p| p.to_string_lossy().into_owned()),
        path: dir.to_string_lossy().into_owned(),
        entries,
        hidden,
        over_limit,
        unreadable,
    })
}

/// Create a new file, adding " (2)" and so on rather than overwriting.
async fn create_new(dir: &Path, name: &str) -> Result<(fs::File, PathBuf), String> {
    let name = safe_name(name)?;
    let (stem, ext) = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, format!(".{ext}")),
        _ => (name, String::new()),
    };
    for n in 1..1000 {
        let candidate = match n {
            1 => dir.join(name),
            _ => dir.join(format!("{stem} ({n}){ext}")),
        };
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
            .await
        {
            Ok(file) => return Ok((file, candidate)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(plain(e)),
        }
    }
    Err("Too many files with that name.".into())
}

/// Deletes a partly received file unless the transfer finished.
struct Partial(Option<PathBuf>);

impl Drop for Partial {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn receive_into(
    recv: &mut RecvStream,
    file: &mut fs::File,
    size: u64,
    name: &str,
    job: &Job<'_>,
) -> Result<(), String> {
    let mut buffer = vec![0u8; CHUNK];
    let mut done = 0u64;
    while done < size {
        let want = (size - done).min(CHUNK as u64) as usize;
        let read = tokio::select! {
            biased;
            _ = job.cancel.cancelled() => {
                let _ = recv.stop(1u32.into());
                return Err(CANCELLED.into());
            }
            read = tokio::time::timeout(IDLE, recv.read(&mut buffer[..want])) => read,
        };
        let n = read
            .map_err(|_| "The transfer stalled.".to_string())?
            .map_err(|_| "The connection dropped.".to_string())?
            .ok_or("The file arrived incomplete.")?;
        file.write_all(&buffer[..n]).await.map_err(plain)?;
        done += n as u64;
        (job.progress)(name, done, size);
    }
    file.flush().await.map_err(plain)
}

async fn send_from(
    send: &mut SendStream,
    file: &mut fs::File,
    size: u64,
    name: &str,
    job: &Job<'_>,
) -> Result<(), String> {
    let mut buffer = vec![0u8; CHUNK];
    let mut done = 0u64;
    while done < size {
        let want = (size - done).min(CHUNK as u64) as usize;
        let n = file.read(&mut buffer[..want]).await.map_err(plain)?;
        if n == 0 {
            return Err("The file changed while it was being sent.".into());
        }
        // Stopping is only honoured while part of the file is still here, so
        // "cancelled" never describes a file that arrived whole. The reset
        // makes the other side delete what it has.
        let written = tokio::select! {
            biased;
            _ = job.cancel.cancelled() => None,
            written = tokio::time::timeout(IDLE, send.write_all(&buffer[..n])) => Some(written),
        };
        let Some(written) = written else {
            let _ = send.reset(1u32.into());
            return Err(CANCELLED.into());
        };
        written
            .map_err(|_| "The transfer stalled.".to_string())?
            .map_err(|_| "The connection dropped.".to_string())?;
        done += n as u64;
        (job.progress)(name, done, size);
    }
    Ok(())
}

async fn open_file(path: &Path) -> Result<(fs::File, u64), String> {
    let meta = fs::metadata(path).await.map_err(plain)?;
    if !meta.is_file() {
        return Err("Only single files can be transferred.".into());
    }
    Ok((fs::File::open(path).await.map_err(plain)?, meta.len()))
}

/// Create a folder, adding " (2)" and so on rather than reusing one. Returns
/// its full path.
pub async fn make_dir(root: Option<&Path>, dir: &str, name: &str) -> Result<String, String> {
    let dir = resolve(root, Some(dir)).await?;
    let name = safe_name(name)?;
    for n in 1..1000 {
        let candidate = match n {
            1 => dir.join(name),
            _ => dir.join(format!("{name} ({n})")),
        };
        match fs::create_dir(&candidate).await {
            Ok(()) => return Ok(candidate.to_string_lossy().into_owned()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(plain(e)),
        }
    }
    Err("Too many folders with that name.".into())
}

/// Whether two paths are the same file, however they are spelled: links,
/// letter case and other aliases included.
#[cfg(unix)]
fn same(a: &std::fs::Metadata, _: &Path, b: &std::fs::Metadata, _: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// Windows: `canonicalize` has resolved links; names ignore case.
#[cfg(not(unix))]
fn same(_: &std::fs::Metadata, a: &Path, _: &std::fs::Metadata, b: &Path) -> bool {
    let fold = |p: &Path| {
        std::fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .to_lowercase()
    };
    fold(a) == fold(b)
}

const PRIVATE: &str = "That holds this app's own keys and settings, which are never shared.";

/// Refuse the app's own folder and everything in it. `path` is already real
/// (from [`resolve`] or [`entry`]).
fn refuse_private(private: &Path, path: &Path) -> Result<(), String> {
    let Ok(kept) = std::fs::metadata(private) else {
        return Ok(());
    };
    for part in path.ancestors() {
        if std::fs::metadata(part).is_ok_and(|m| same(&m, part, &kept, private)) {
            return Err(PRIVATE.into());
        }
    }
    Ok(())
}

/// Also refuse renaming or deleting a folder (or link) the app's folder is
/// reached through.
fn refuse_holder(private: &Path, path: &Path) -> Result<(), String> {
    let Ok(target) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    let real = std::fs::canonicalize(private).unwrap_or_else(|_| private.to_path_buf());
    for part in private.ancestors().chain(real.ancestors()) {
        if std::fs::symlink_metadata(part).is_ok_and(|m| same(&m, part, &target, path)) {
            return Err(PRIVATE.into());
        }
    }
    Ok(())
}

/// What one session may reach.
struct Reach<'a> {
    root: Option<&'a Path>,
    private: Option<&'a Path>,
}

impl Reach<'_> {
    /// A file or folder to read or write in.
    async fn open(&self, path: Option<&str>) -> Result<PathBuf, String> {
        let real = resolve(self.root, path).await?;
        match self.private {
            Some(private) => refuse_private(private, &real).map(|()| real),
            None => Ok(real),
        }
    }

    /// An entry to rename or delete.
    async fn change(&self, path: &str) -> Result<(), String> {
        let path = entry(self.root, path).await?;
        if let Some(private) = self.private {
            // A link into the folder is only a link; what matters is where
            // the entry itself is.
            if let Some(parent) = path.parent() {
                refuse_private(private, parent)?;
            }
            refuse_holder(private, &path)?;
        }
        Ok(())
    }
}

/// The entry itself (not what a link points to), which must not be a shared or
/// system top folder.
async fn entry(root: Option<&Path>, path: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(path);
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err("That cannot be changed.".into());
    };
    let parent = resolve(root, parent.to_str()).await?;
    let path = parent.join(name);
    fs::symlink_metadata(&path).await.map_err(plain)?;
    if path == home() {
        return Err("That cannot be changed.".into());
    }
    Ok(path)
}

async fn rename(root: Option<&Path>, path: &str, name: &str) -> Result<(), String> {
    let from = entry(root, path).await?;
    let to = from.with_file_name(safe_name(name)?);
    if let Ok(there) = fs::symlink_metadata(&to).await {
        // Where the disk ignores case, the file itself answers to the new
        // name; changing only the case of its letters is fine.
        let fold = |p: &Path| p.file_name().map(|n| n.to_string_lossy().to_lowercase());
        let itself = fold(&from) == fold(&to)
            && fs::symlink_metadata(&from)
                .await
                .is_ok_and(|here| same(&here, &from, &there, &to));
        if !itself {
            return Err("Something with that name is already there.".into());
        }
    }
    fs::rename(from, to).await.map_err(plain)
}

/// Moves to the Trash. In a confined (simulated) folder it deletes, so tests
/// leave the real Trash alone.
async fn delete(root: Option<&Path>, path: &str) -> Result<(), String> {
    let path = entry(root, path).await?;
    if root.is_some() {
        let meta = fs::symlink_metadata(&path).await.map_err(plain)?;
        return if meta.is_dir() {
            fs::remove_dir_all(&path).await.map_err(plain)
        } else {
            fs::remove_file(&path).await.map_err(plain)
        };
    }
    to_trash(path).await
}

#[cfg(desktop)]
async fn to_trash(path: PathBuf) -> Result<(), String> {
    tokio::task::spawn_blocking(move || trash::delete(path))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("Could not move that to the Trash: {e}"))
}

/// Phones are never the controlled side, so nothing asks this of them.
#[cfg(mobile)]
async fn to_trash(_: PathBuf) -> Result<(), String> {
    Err("Files cannot be deleted on a phone.".into())
}

async fn handle(
    reach: &Reach<'_>,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<(), String> {
    let root = reach.root;
    let quiet = Job::quiet();
    match read::<Request>(recv, MAX_REQUEST).await? {
        Request::List { path } => {
            let dir = reach.open(path.as_deref()).await?;
            let listing = list(root, dir.to_str()).await?;
            write(send, &Reply::Listing(listing)).await
        }
        Request::Get { path } => {
            let path = reach.open(Some(&path)).await?;
            let (mut file, size) = open_file(&path).await?;
            write(send, &Reply::File { size }).await?;
            send_from(send, &mut file, size, "", &quiet).await
        }
        Request::MakeDir { dir, name } => {
            reach.open(Some(&dir)).await?;
            let name = make_dir(root, &dir, &name).await?;
            write(send, &Reply::Saved { name }).await
        }
        Request::Rename { path, name } => {
            reach.change(&path).await?;
            rename(root, &path, &name).await?;
            write(send, &Reply::Ready).await
        }
        Request::Delete { path } => {
            reach.change(&path).await?;
            delete(root, &path).await?;
            write(send, &Reply::Ready).await
        }
        Request::Put { dir, name, size } => {
            let dir = reach.open(Some(&dir)).await?;
            let (mut file, path) = create_new(&dir, &name).await?;
            let mut partial = Partial(Some(path.clone()));
            write(send, &Reply::Ready).await?;
            receive_into(recv, &mut file, size, "", &quiet).await?;
            partial.0 = None;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or(name);
            write(send, &Reply::Saved { name }).await
        }
    }
}

/// Answer one stream. `allowed` is the permission for this session; `private`
/// is the app's own folder, which no session may touch.
pub async fn serve(
    allowed: bool,
    root: Option<PathBuf>,
    private: PathBuf,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let result = if allowed {
        // A simulated computer's shared folder sits inside its own settings
        // folder; being confined there already keeps the rest out of reach.
        let inside = root.as_deref().is_some_and(|root| {
            let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            let (root, private) = (real(root), real(&private));
            root != private && root.starts_with(&private)
        });
        let reach = Reach {
            root: root.as_deref(),
            private: (!inside).then_some(private.as_path()),
        };
        handle(&reach, &mut send, &mut recv).await
    } else {
        // Read the request so the refusal is not lost to a reset.
        let _ = read::<Request>(&mut recv, MAX_REQUEST).await;
        Err("File access was not allowed for this session.".to_string())
    };
    if let Err(message) = result {
        let _ = write(&mut send, &Reply::Error { message }).await;
    }
    let _ = send.finish();
    let _ = send.stopped().await;
}

async fn ask(
    conn: &Connection,
    request: Request,
) -> Result<(SendStream, RecvStream, Reply), String> {
    let lost = |_| "The connection dropped.".to_string();
    let (mut send, mut recv) = conn.open_bi().await.map_err(lost)?;
    write(&mut send, &request).await?;
    match tokio::time::timeout(IDLE, read::<Reply>(&mut recv, MAX_REPLY))
        .await
        .map_err(|_| "The other computer did not answer.".to_string())??
    {
        Reply::Error { message } => Err(message),
        reply => Ok((send, recv, reply)),
    }
}

const UNEXPECTED: &str = "The other computer sent an unexpected reply.";

pub async fn remote_list(conn: &Connection, path: Option<String>) -> Result<Listing, String> {
    match ask(conn, Request::List { path }).await?.2 {
        Reply::Listing(listing) => Ok(listing),
        _ => Err(UNEXPECTED.into()),
    }
}

/// Copy a remote file into a local folder. Returns the name it was saved as.
pub async fn download(
    conn: &Connection,
    remote: &str,
    local_root: Option<&Path>,
    local_dir: &str,
    job: &Job<'_>,
) -> Result<String, String> {
    // The name comes from the other computer's path: keep only a safe last part.
    let name = remote.rsplit(['/', '\\']).next().unwrap_or_default();
    let dir = resolve(local_root, Some(local_dir)).await?;
    let request = Request::Get {
        path: remote.to_string(),
    };
    let (_send, mut recv, reply) = tokio::select! {
        biased;
        _ = job.cancel.cancelled() => return Err(CANCELLED.into()),
        asked = ask(conn, request) => asked?,
    };
    let Reply::File { size } = reply else {
        return Err(UNEXPECTED.into());
    };
    let (mut file, path) = create_new(&dir, name).await?;
    let mut partial = Partial(Some(path.clone()));
    receive_into(&mut recv, &mut file, size, name, job).await?;
    partial.0 = None;
    Ok(path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default())
}

/// Copy a local file into a remote folder. Returns the name it was saved as.
pub async fn upload(
    conn: &Connection,
    local_root: Option<&Path>,
    local: &str,
    remote_dir: &str,
    job: &Job<'_>,
) -> Result<String, String> {
    let local = resolve(local_root, Some(local)).await?;
    let (mut file, size) = open_file(&local).await?;
    let name = local
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let request = Request::Put {
        dir: remote_dir.to_string(),
        name: name.clone(),
        size,
    };
    // Giving up here closes the stream early, so nothing is kept over there.
    let (mut send, mut recv, reply) = tokio::select! {
        biased;
        _ = job.cancel.cancelled() => return Err(CANCELLED.into()),
        asked = ask(conn, request) => asked?,
    };
    if !matches!(reply, Reply::Ready) {
        return Err(UNEXPECTED.into());
    }
    send_from(&mut send, &mut file, size, &name, job).await?;
    let _ = send.finish();
    match read::<Reply>(&mut recv, MAX_REPLY).await? {
        Reply::Saved { name } => Ok(name),
        Reply::Error { message } => Err(message),
        _ => Err(UNEXPECTED.into()),
    }
}

pub async fn remote_make_dir(conn: &Connection, dir: &str, name: &str) -> Result<String, String> {
    let request = Request::MakeDir {
        dir: dir.to_string(),
        name: name.to_string(),
    };
    match ask(conn, request).await?.2 {
        Reply::Saved { name } => Ok(name),
        _ => Err(UNEXPECTED.into()),
    }
}

pub async fn remote_rename(conn: &Connection, path: &str, name: &str) -> Result<(), String> {
    let request = Request::Rename {
        path: path.to_string(),
        name: name.to_string(),
    };
    ask(conn, request).await.map(|_| ())
}

pub async fn remote_delete(conn: &Connection, path: &str) -> Result<(), String> {
    let request = Request::Delete {
        path: path.to_string(),
    };
    ask(conn, request).await.map(|_| ())
}

/// Folder copies stop at these, so that none can run forever.
const MAX_DEPTH: usize = 32;
const MAX_FILES: usize = 10_000;
const MAX_FOLDERS: usize = 10_000;

fn last_part(path: &str) -> &str {
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
}

/// What a folder copy did and did not take.
#[derive(Debug, Default, PartialEq)]
pub struct Copied {
    pub files: usize,
    pub hidden: usize,
    pub over_limit: usize,
    /// Files and folders that could not be opened.
    pub unreadable: usize,
    /// Links leading back to a folder they are inside.
    pub loops: usize,
}

impl std::fmt::Display for Copied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Copied the folder ({} files).", self.files)?;
        let skipped: Vec<String> = [
            (self.hidden, "hidden (names starting with a dot)"),
            (self.over_limit, "past the limit of 5,000 in one folder"),
            (self.unreadable, "that could not be opened"),
            (self.loops, "links that lead back to a folder they are in"),
        ]
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, why)| format!("{n} {why}"))
        .collect();
        if !skipped.is_empty() {
            write!(f, " Not copied: {}.", skipped.join(", "))?;
        }
        Ok(())
    }
}

/// Whether a failed file ends the whole copy. Trouble with one file does not.
fn ends_the_copy(conn: &Connection, reason: &str) -> bool {
    conn.close_reason().is_some()
        || [
            CANCELLED,
            "The connection dropped.",
            "The transfer stalled.",
            "The other computer did not answer.",
            "File access was not allowed for this session.",
            "The disk is full.",
        ]
        .contains(&reason)
}

/// A folder still to be copied.
struct Folder {
    source: String,
    /// Where it goes: the folder to make it in. `None` for the top one, which
    /// is already made.
    into: Option<(String, String)>,
    target: String,
    /// The real paths of the folders it is inside.
    inside: Vec<PathBuf>,
}

/// Copy a folder and what is in it, in either direction.
pub async fn copy_folder(
    conn: &Connection,
    sending: bool,
    local_root: Option<&Path>,
    from: &str,
    to: &str,
    job: &Job<'_>,
) -> Result<Copied, String> {
    let name = safe_name(last_part(from))?.to_string();
    let make = |dir: String, name: String| async move {
        if sending {
            remote_make_dir(conn, &dir, &name).await
        } else {
            make_dir(local_root, &dir, &name).await
        }
    };
    let top = make(to.to_string(), name).await?;
    let mut pending = vec![Folder {
        source: from.to_string(),
        into: None,
        target: top,
        inside: Vec::new(),
    }];
    let mut copied = Copied::default();
    let mut folders = 0;
    while let Some(folder) = pending.pop() {
        if job.cancel.is_cancelled() {
            return Err(CANCELLED.into());
        }
        let listing = if sending {
            list(local_root, Some(&folder.source)).await
        } else {
            remote_list(conn, Some(folder.source.clone())).await
        };
        // A listing says where the folder really is: one that holds a folder
        // it is inside is a link going round.
        let goes_round = listing
            .as_ref()
            .is_ok_and(|l| folder.inside.iter().any(|outer| outer.starts_with(&l.path)));
        if goes_round {
            copied.loops += 1;
            continue;
        }
        let target = match folder.into {
            Some((dir, name)) => make(dir, name).await?,
            None => folder.target,
        };
        let listing = match listing {
            Ok(listing) => listing,
            // One closed subfolder is reported; the rest still copies.
            Err(e) if !folder.inside.is_empty() && !ends_the_copy(conn, &e) => {
                copied.unreadable += 1;
                continue;
            }
            Err(e) => return Err(e),
        };
        copied.hidden += listing.hidden;
        copied.over_limit += listing.over_limit;
        copied.unreadable += listing.unreadable;
        let mut inside = folder.inside;
        inside.push(PathBuf::from(&listing.path));
        for entry in listing.entries {
            if job.cancel.is_cancelled() {
                return Err(CANCELLED.into());
            }
            if entry.dir {
                if inside.len() > MAX_DEPTH {
                    return Err("That folder is nested too deeply.".into());
                }
                folders += 1;
                if folders > MAX_FOLDERS {
                    return Err(format!("Stopped after {MAX_FOLDERS} folders."));
                }
                let name = safe_name(&entry.name)?.to_string();
                pending.push(Folder {
                    source: entry.path,
                    into: Some((target.clone(), name)),
                    target: String::new(),
                    inside: inside.clone(),
                });
                continue;
            }
            if copied.files == MAX_FILES {
                return Err(format!("Stopped after {MAX_FILES} files."));
            }
            let done = if sending {
                upload(conn, local_root, &entry.path, &target, job).await
            } else {
                download(conn, &entry.path, local_root, &target, job).await
            };
            match done {
                Ok(_) => copied.files += 1,
                Err(e) if !ends_the_copy(conn, &e) => copied.unreadable += 1,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(copied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_could_escape_are_refused() {
        for bad in ["", ".", "..", "a/b", "a\\b", "x\0y", "line\nbreak"] {
            assert!(safe_name(bad).is_err(), "{bad:?}");
        }
        assert_eq!(safe_name("report (2).pdf"), Ok("report (2).pdf"));
    }

    #[tokio::test]
    async fn a_shared_folder_cannot_be_left_and_files_are_not_overwritten() {
        let base = std::env::temp_dir().join(format!("files-test-{}", std::process::id()));
        let root = base.join("shared");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(base.join("secret.txt"), "x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&base, root.join("way-out")).unwrap();

        let outside = base.to_string_lossy().into_owned();
        assert!(list(Some(&root), Some(&outside)).await.is_err());
        let dotted = format!("{}/..", root.display());
        assert!(list(Some(&root), Some(&dotted)).await.is_err());
        #[cfg(unix)]
        {
            let link = root.join("way-out").to_string_lossy().into_owned();
            assert!(list(Some(&root), Some(&link)).await.is_err());
        }
        assert!(list(Some(&root), None).await.unwrap().parent.is_none());

        let (_, first) = create_new(&root, "a.txt").await.unwrap();
        let (_, second) = create_new(&root, "a.txt").await.unwrap();
        assert!(first.ends_with("a.txt") && second.ends_with("a (2).txt"));
        std::fs::remove_dir_all(&base).unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("files-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::canonicalize(&base).unwrap()
    }

    #[tokio::test]
    async fn the_apps_own_folder_cannot_be_reached_or_moved() {
        let base = scratch("private");
        let private = base.join("Library/App");
        std::fs::create_dir_all(private.join("sub")).unwrap();
        std::fs::write(private.join("config.json"), "keys").unwrap();
        std::fs::create_dir_all(base.join("other")).unwrap();
        let reach = Reach {
            root: Some(&base),
            private: Some(&private),
        };
        let mut reads = vec![
            private.clone(),
            private.join("config.json"),
            private.join("sub"),
            base.join("other/../Library/App/config.json"),
        ];
        let mut changes = vec![
            private.clone(),
            private.join("config.json"),
            base.join("Library"),
        ];
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&private, base.join("shortcut")).unwrap();
            reads.push(base.join("shortcut"));
            reads.push(base.join("shortcut/config.json"));
            changes.push(base.join("shortcut/config.json"));
        }
        // Where the disk ignores case, other spellings are the same folder.
        if std::fs::metadata(base.join("library/app")).is_ok() {
            reads.push(base.join("library/APP/Config.json"));
            changes.push(base.join("LIBRARY"));
            changes.push(base.join("library/app/CONFIG.JSON"));
        }
        for path in reads {
            let got = reach.open(path.to_str()).await;
            assert_eq!(got, Err(PRIVATE.to_string()), "{path:?}");
        }
        for path in changes {
            let got = reach.change(path.to_str().unwrap()).await;
            assert_eq!(got, Err(PRIVATE.to_string()), "{path:?}");
        }
        // Everything else still works, the link itself included.
        assert!(reach.open(base.join("Library").to_str()).await.is_ok());
        assert!(reach
            .change(base.join("other").to_str().unwrap())
            .await
            .is_ok());
        #[cfg(unix)]
        assert!(reach
            .change(base.join("shortcut").to_str().unwrap())
            .await
            .is_ok());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[tokio::test]
    async fn a_listing_counts_what_it_leaves_out() {
        let base = scratch("skipped");
        std::fs::write(base.join(".env"), "x").unwrap();
        for i in 0..MAX_ENTRIES + 3 {
            std::fs::write(base.join(format!("f{i}")), "").unwrap();
        }
        let listing = list(Some(&base), None).await.unwrap();
        assert_eq!(listing.entries.len(), MAX_ENTRIES);
        assert_eq!((listing.hidden, listing.over_limit), (1, 3));
        let said = Copied {
            files: 2,
            hidden: 1,
            over_limit: 3,
            unreadable: 0,
            loops: 0,
        }
        .to_string();
        assert!(
            said.contains("Not copied: 1 hidden") && said.contains("3 past"),
            "{said}"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }
}
