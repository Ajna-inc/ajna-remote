//! Teams without accounts: a team is its admin's two keys. The admin uploads
//! one signed document holding the members and an opaque, client-encrypted
//! block (the computer list). Documents stay on disk; only who may read each
//! one is held in memory.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;

use data_encoding::{BASE64, HEXLOWER};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::directory::{Bucket, CLOCK_SKEW, PerClient, now};
use crate::signed::{Envelope, is_hex};
use crate::store;

pub const MAX_BODY: usize = 128 * 1024;
/// Characters of base64 in `data`: 64 KiB once decoded.
const MAX_DATA: usize = 87_384;
const MAX_MEMBERS: usize = 100;
/// When there is no room, teams nobody has used for this long make some.
const UNUSED: u64 = 365 * 24 * 3600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Team {
    #[serde(rename = "type")]
    kind: String,
    team: String,
    version: u64,
    time: u64,
    members: Vec<Member>,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    id: String,
    fingerprint: String,
}

/// The team id: it commits to both of the admin's keys, so whoever has the id
/// can check a document without trusting the server.
pub fn team_id(admin: &[u8; 32], mldsa_key: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"screenshare/team-id/1");
    hash.update(admin);
    hash.update(mldsa_key);
    HEXLOWER.encode(&hash.finalize())
}

struct Summary {
    version: u64,
    admin: String,
    /// Of the admin's ML-DSA key.
    admin_fingerprint: String,
    /// Id and fingerprint.
    members: HashMap<String, String>,
    used: u64,
}

impl Summary {
    fn of(envelope: &Envelope, team: &Team, used: u64) -> Self {
        Self {
            version: team.version,
            admin: envelope.id.clone(),
            admin_fingerprint: BASE64
                .decode(envelope.mldsa_key.as_bytes())
                .map(|key| HEXLOWER.encode(&Sha256::digest(key)))
                .unwrap_or_default(),
            members: team
                .members
                .iter()
                .map(|m| (m.id.clone(), m.fingerprint.clone()))
                .collect(),
            used,
        }
    }

    fn has(&self, id: &str) -> bool {
        self.admin == id || self.members.contains_key(id)
    }

    /// By both keys.
    fn holds(&self, id: &str, fingerprint: &str) -> bool {
        (self.admin == id && self.admin_fingerprint == fingerprint)
            || self.members.get(id).is_some_and(|f| f == fingerprint)
    }
}

struct Inner {
    teams: HashMap<String, Summary>,
    writes: Bucket,
    client_writes: PerClient,
    new_teams: Bucket,
    client_new_teams: PerClient,
    reads: Bucket,
    client_reads: PerClient,
}

pub struct Teams {
    folder: PathBuf,
    max: usize,
    inner: Mutex<Inner>,
}

fn parse(body: &[u8]) -> Option<(Envelope, Team)> {
    let envelope: Envelope = serde_json::from_slice(body).ok()?;
    let team: Team = serde_json::from_str(&envelope.document).ok()?;
    Some((envelope, team))
}

impl Teams {
    pub fn new(folder: PathBuf, max: usize) -> Self {
        let mut teams = HashMap::new();
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            let used = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map_or_else(now, |d| d.as_secs());
            match std::fs::read(&path).ok().and_then(|b| parse(&b)) {
                Some((envelope, team)) if path.file_stem().is_some_and(|n| *n == *team.team) => {
                    let summary = Summary::of(&envelope, &team, used);
                    teams.insert(team.team, summary);
                }
                _ => {
                    eprintln!("unreadable team file, set aside: {}", path.display());
                    let _ = std::fs::rename(&path, path.with_extension("damaged"));
                }
            }
        }
        Self {
            folder,
            max,
            inner: Mutex::new(Inner {
                teams,
                writes: Bucket::new(5.0),
                client_writes: PerClient::with_burst(0.5, 8.0),
                new_teams: Bucket::with_burst(0.1, 20.0),
                client_new_teams: PerClient::with_burst(1.0 / 600.0, 3.0),
                reads: Bucket::new(50.0),
                client_reads: PerClient::with_burst(2.0, 20.0),
            }),
        }
    }

    fn path(&self, team: &str) -> PathBuf {
        self.folder.join(format!("{team}.json"))
    }

    /// Create or replace a team. Only its admin's signatures are accepted.
    pub fn publish(&self, from: Option<IpAddr>, body: &[u8]) -> (u16, String) {
        let bad = || (400, "bad request".to_string());
        let Some((envelope, team)) = parse(body) else {
            return bad();
        };
        let mut seen = HashSet::new();
        if team.kind != "screenshare/team/1"
            || team.version == 0
            || team.members.len() > MAX_MEMBERS
            || !is_hex::<32>(&envelope.id)
            || team.members.iter().any(|m| {
                !is_hex::<32>(&m.id) || !is_hex::<32>(&m.fingerprint) || !seen.insert(&m.id)
            })
        {
            return bad();
        }
        if team.data.len() > MAX_DATA {
            return (413, "too large".into());
        }
        if now().abs_diff(team.time) > CLOCK_SKEW {
            return (400, "clock is wrong".into());
        }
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
        if team.team != team_id(&signer.id, &signer.mldsa_key) {
            return (403, "not this team's admin".into());
        }

        // Held while writing: the version check and the write are one step.
        let Ok(mut inner) = self.inner.lock() else {
            return (500, "unavailable".into());
        };
        match inner.teams.get(&team.team) {
            Some(old) if old.version.checked_add(1) != Some(team.version) => {
                return (409, format!("version {}", old.version));
            }
            Some(_) => {}
            None => {
                if !inner.client_new_teams.take(from) || !inner.new_teams.take() {
                    return (429, "busy, try again".into());
                }
                if inner.teams.len() >= self.max {
                    let cutoff = now().saturating_sub(UNUSED);
                    inner.teams.retain(|id, t| {
                        let keep = t.used > cutoff;
                        if !keep {
                            let _ = std::fs::remove_file(self.path(id));
                        }
                        keep
                    });
                    if inner.teams.len() >= self.max {
                        return (503, "no room for more teams".into());
                    }
                }
            }
        }
        let path = self.path(&team.team);
        if let Err(e) = store::write(&path, body) {
            eprintln!("could not write {}: {e}", path.display());
            return (500, "unavailable".into());
        }
        let summary = Summary::of(&envelope, &team, now());
        inner.teams.insert(team.team.clone(), summary);
        (200, team.version.to_string())
    }

    /// The team's document, for its admin and members only. Anyone else is told
    /// what they would be told if there were no such team.
    pub fn fetch(&self, from: Option<IpAddr>, team: &str, caller: &str) -> (u16, String) {
        let Ok(mut inner) = self.inner.lock() else {
            return (500, "unavailable".into());
        };
        if !inner.client_reads.take(from) || !inner.reads.take() {
            return (429, "busy, try again".into());
        }
        let none = || (404, "no such team".to_string());
        let Some(summary) = inner.teams.get_mut(team).filter(|t| t.has(caller)) else {
            return none();
        };
        // `team` is a key of the map, so it is safe to name a file with.
        let path = self.path(team);
        let Ok(json) = std::fs::read_to_string(&path) else {
            return (500, "unavailable".into());
        };
        // Noted once a day, so that a team in use is not freed.
        if now().saturating_sub(summary.used) > 24 * 3600 {
            summary.used = now();
            let _ = std::fs::File::options()
                .append(true)
                .open(&path)
                .and_then(|f| f.set_modified(SystemTime::now()));
        }
        (200, json)
    }

    /// Whether `id` is the admin or a member of `team`.
    pub fn has(&self, team: &str, id: &str, fingerprint: &str) -> bool {
        self.inner.lock().is_ok_and(|inner| {
            inner
                .teams
                .get(team)
                .is_some_and(|t| t.holds(id, fingerprint))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("teams-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        folder
    }

    fn body(team: &str, used: &str) -> String {
        let document = serde_json::json!({
            "type": "screenshare/team/1", "team": team, "version": 1, "time": 1,
            "members": [{"id": used, "fingerprint": "00".repeat(32)}], "data": "",
        });
        serde_json::json!({
            "document": document.to_string(), "id": "aa", "mldsa_key": "",
            "ed25519": "", "mldsa": "",
        })
        .to_string()
    }

    #[test]
    fn a_damaged_file_is_set_aside_and_the_rest_load() {
        let folder = folder("damaged");
        let (good, bad) = ("11".repeat(32), "22".repeat(32));
        store::write(
            &folder.join(format!("{good}.json")),
            body(&good, "m").as_bytes(),
        )
        .unwrap();
        std::fs::write(folder.join(format!("{bad}.json")), b"{\"docu").unwrap();
        // Left by a write that never finished.
        std::fs::write(folder.join(format!("{good}.tmp")), b"half").unwrap();
        let teams = Teams::new(folder.clone(), 10);
        assert!(teams.has(&good, "m", &"00".repeat(32)));
        assert!(!teams.has(&good, "m", &"11".repeat(32)));
        assert!(!teams.has(&bad, "m", &"00".repeat(32)));
        assert!(folder.join(format!("{bad}.damaged")).exists());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn reads_are_limited_for_each_address() {
        let teams = Teams::new(folder("reads"), 10);
        let from = Some("203.0.113.7".parse().unwrap());
        let limited = (0..100)
            .filter(|_| teams.fetch(from, "x", "y").0 == 429)
            .count();
        assert!(limited >= 70, "{limited}");
        let other = Some("198.51.100.9".parse().unwrap());
        assert_eq!(teams.fetch(other, "x", "y").0, 404);
    }
}
