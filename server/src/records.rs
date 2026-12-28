//! Signed number records: what a lookup needs to be checked by the client.
//! One file each, so none are held in memory.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;

use data_encoding::HEXLOWER;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::directory::{Bucket, CLOCK_SKEW, Directory, PerClient, hex_bytes, now};
use crate::signed::{Envelope, is_hex};
use crate::store;

/// An envelope with a record in it is about 7.5 KiB.
pub const MAX_BODY: usize = 12 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    #[serde(rename = "type")]
    kind: String,
    id: String,
    fingerprint: String,
    time: u64,
}

struct Inner {
    count: usize,
    writes: Bucket,
    client_writes: PerClient,
}

pub struct Records {
    folder: PathBuf,
    max: usize,
    inner: Mutex<Inner>,
}

fn read(path: &std::path::Path) -> Option<(Vec<u8>, Record)> {
    let bytes = std::fs::read(path).ok()?;
    let envelope: Envelope = serde_json::from_slice(&bytes).ok()?;
    let record = serde_json::from_str(&envelope.document).ok()?;
    Some((bytes, record))
}

impl Records {
    /// Records whose number is gone or has passed to another computer are
    /// removed.
    pub fn new(folder: PathBuf, max: usize, directory: &Directory) -> Self {
        let mut count = 0;
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            let number = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".json"))
                .and_then(|n| n.parse().ok());
            let Some(number) = number else { continue };
            let owner = directory.id_of(number);
            if read(&path).is_some_and(|(_, r)| Some(&r.id) != owner.as_ref()) || owner.is_none() {
                let _ = std::fs::remove_file(&path);
            } else {
                count += 1;
            }
        }
        Self {
            folder,
            max,
            inner: Mutex::new(Inner {
                count,
                writes: Bucket::new(20.0),
                client_writes: PerClient::with_burst(1.0, 8.0),
            }),
        }
    }

    fn path(&self, number: &str) -> PathBuf {
        self.folder.join(format!("{number}.json"))
    }

    /// Register a number and keep the signed record for it.
    pub fn publish(
        &self,
        directory: &Directory,
        from: Option<IpAddr>,
        body: &[u8],
    ) -> (u16, String) {
        let bad = || (400, "bad request".to_string());
        let Ok(envelope) = serde_json::from_slice::<Envelope>(body) else {
            return bad();
        };
        let Ok(record) = serde_json::from_str::<Record>(&envelope.document) else {
            return bad();
        };
        if record.kind != "screenshare/record/1"
            || record.id != envelope.id
            || !is_hex::<32>(&record.id)
            || !is_hex::<32>(&record.fingerprint)
        {
            return bad();
        }
        if now().abs_diff(record.time) > CLOCK_SKEW {
            return (400, "clock is wrong".into());
        }
        // Verifying costs more than anything else here, so it is limited first.
        {
            let Ok(mut inner) = self.inner.lock() else {
                return (500, "unavailable".into());
            };
            if !inner.client_writes.take(from) || !inner.writes.take() {
                return (429, "busy, try again".into());
            }
        }
        let Some(signer) = envelope.verify() else {
            return (403, "bad signature".into());
        };
        if HEXLOWER.encode(&Sha256::digest(&signer.mldsa_key)) != record.fingerprint {
            return (403, "fingerprint is not of this key".into());
        }
        let Some(id) = hex_bytes::<32>(&record.id) else {
            return bad();
        };
        let (status, number) = directory.claim(from, &record.id, &id, &record.fingerprint);
        if status != 200 {
            return (status, number);
        }
        // Held while writing, so two writes of one record cannot mix.
        let Ok(mut inner) = self.inner.lock() else {
            return (500, "unavailable".into());
        };
        let path = self.path(&number);
        let old = read(&path);
        if let Some((_, old)) = &old
            && old.id == record.id
        {
            if record.time < old.time {
                return (409, "a newer record is stored".into());
            }
            // Written again only when it changes, or once a day.
            if old.fingerprint == record.fingerprint && record.time - old.time < 24 * 3600 {
                return (200, number);
            }
        }
        let new = old.is_none() && !path.exists();
        if new && inner.count >= self.max {
            return (503, "no room for more records".into());
        }
        if let Err(e) = store::write(&path, body) {
            eprintln!("could not write {}: {e}", path.display());
            return (500, "unavailable".into());
        }
        if new {
            inner.count += 1;
        }
        (200, number)
    }

    /// The record for a number, if it matches what the number now stands for.
    pub fn fetch(
        &self,
        directory: &Directory,
        from: Option<IpAddr>,
        number: &str,
    ) -> (u16, String) {
        // The same checks and limits as a plain lookup.
        let found = match directory.lookup(from, number) {
            Ok(found) => found,
            Err(refused) => return refused,
        };
        let Ok(number) = number.parse::<u64>() else {
            return (400, "bad request".into());
        };
        read(&self.path(&number.to_string()))
            .filter(|(_, r)| found.id == r.id && found.fingerprint == r.fingerprint)
            .and_then(|(bytes, _)| String::from_utf8(bytes).ok())
            .map_or((404, "no record".into()), |json| (200, json))
    }
}
