//! Signed update files, served as they are. The server signs nothing and holds
//! no key; the app checks the signature.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use http_body_util::Full;
use hyper::body::{Body, Bytes, Frame, SizeHint};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::directory::address_key;

/// Downloads at once, so memory has a ceiling.
const MAX_DOWNLOADS: usize = 64;
/// Downloads at once from one address, so it cannot hold every slot.
const PER_ADDRESS: usize = 4;
const CHUNK: usize = 32 * 1024;

pub struct Updates {
    folder: PathBuf,
    slots: Arc<Semaphore>,
    by_address: Arc<Mutex<HashMap<u128, usize>>>,
}

/// One address's download, counted until dropped.
struct Share(Arc<Mutex<HashMap<u128, usize>>>, Option<u128>);

impl Drop for Share {
    fn drop(&mut self) {
        if let (Some(key), Ok(mut counts)) = (self.1, self.0.lock())
            && let Some(n) = counts.get_mut(&key)
        {
            *n -= 1;
            if *n == 0 {
                counts.remove(&key);
            }
        }
    }
}

/// A file read a piece at a time.
pub struct FileBody {
    file: File,
    left: u64,
    _slot: OwnedSemaphorePermit,
    _share: Share,
}

impl Body for FileBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        let mut buffer = vec![0; self.left.min(CHUNK as u64) as usize];
        match self.file.read(&mut buffer) {
            Ok(n) if n > 0 => {
                buffer.truncate(n);
                self.left -= n as u64;
                Poll::Ready(Some(Ok(Frame::data(buffer.into()))))
            }
            // Cut short: the length will not match and the client sees that.
            _ => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

/// A plain file name: nothing that leads out of the folder or is hidden.
pub fn is_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl Updates {
    pub fn new(folder: PathBuf) -> Self {
        Self {
            folder,
            slots: Arc::new(Semaphore::new(MAX_DOWNLOADS)),
            by_address: Default::default(),
        }
    }

    pub fn open(&self, name: &str, from: Option<IpAddr>) -> Result<FileBody, (u16, &'static str)> {
        let none = (404, "no such file");
        if !is_name(name) {
            return Err(none);
        }
        let path = self.folder.join(name);
        // Checked before opening: opening a pipe would wait for ever.
        let meta = std::fs::metadata(&path).map_err(|_| none)?;
        if !meta.is_file() {
            return Err(none);
        }
        let slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| (503, "busy, try again"))?;
        let key = from.map(address_key);
        if let Some(key) = key {
            let mut counts = self
                .by_address
                .lock()
                .map_err(|_| (503, "busy, try again"))?;
            let n = counts.entry(key).or_insert(0);
            if *n >= PER_ADDRESS {
                return Err((503, "busy, try again"));
            }
            *n += 1;
        }
        let share = Share(self.by_address.clone(), key);
        let file = File::open(&path).map_err(|_| none)?;
        Ok(FileBody {
            file,
            left: meta.len(),
            _slot: slot,
            _share: share,
        })
    }
}

pub fn text(body: impl Into<Bytes>) -> Full<Bytes> {
    Full::new(body.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_leave_the_folder() {
        assert!(is_name("app_1.2-x86.tar.gz"));
        for name in ["", ".", "..", ".hidden", "a/b", "a\\b", "%2e", "a b"] {
            assert!(!is_name(name), "{name}");
        }
    }

    #[test]
    fn one_address_cannot_hold_every_download() {
        let folder = std::env::temp_dir().join(format!("updates-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("f"), b"x").unwrap();
        let updates = Updates::new(folder.clone());
        let from = Some("203.0.113.7".parse().unwrap());
        let held: Vec<_> = (0..PER_ADDRESS)
            .map(|_| updates.open("f", from).ok().unwrap())
            .collect();
        assert_eq!(updates.open("f", from).err().map(|e| e.0), Some(503));
        assert!(
            updates
                .open("f", Some("198.51.100.9".parse().unwrap()))
                .is_ok()
        );
        drop(held);
        assert!(updates.open("f", from).is_ok());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
