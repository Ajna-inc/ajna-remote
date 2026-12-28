//! Who has connected to this computer, kept in the settings folder (which no
//! viewer can reach) and nowhere else.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::protocol::Access;

/// The oldest are forgotten past this.
pub const MAX_VISITS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum How {
    /// A person here pressed Allow.
    Accepted,
    /// With the password.
    Password,
    /// A trusted computer that is let in without asking.
    Unasked,
}

/// One session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Visit {
    pub id: u64,
    pub address: String,
    /// Only if the server confirmed it.
    pub number: Option<String>,
    pub name: Option<String>,
    /// Unix seconds.
    pub started: u64,
    /// `None` while it lasts, or if the app stopped during it.
    pub ended: Option<u64>,
    /// Everything that was allowed at any time during it.
    pub allowed: Access,
    pub how: How,
}

static CHANGING: Mutex<()> = Mutex::new(());

fn changing() -> MutexGuard<'static, ()> {
    CHANGING.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct History(PathBuf);

impl History {
    /// `dir` is the settings folder.
    pub fn new(dir: PathBuf) -> Self {
        Self(dir.join("history.json"))
    }

    fn read(&self) -> Result<Vec<Visit>, String> {
        match std::fs::read(&self.0) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("The connection history cannot be read ({e}).")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("The connection history cannot be read ({e}).")),
        }
    }

    fn write(&self, visits: &[Visit]) -> Result<(), String> {
        let json = serde_json::to_vec(visits).map_err(|e| e.to_string())?;
        crate::config::write_private(&self.0, &json)
    }

    /// Newest first.
    pub fn list(&self) -> Result<Vec<Visit>, String> {
        let _one = changing();
        let mut visits = self.read()?;
        visits.reverse();
        Ok(visits)
    }

    pub fn clear(&self) -> Result<(), String> {
        let _one = changing();
        self.write(&[])
    }

    /// Record a session that is starting; its id is filled in and returned.
    pub fn start(&self, mut visit: Visit) -> Result<u64, String> {
        let _one = changing();
        let mut visits = self.read().or_else(|_| {
            // A damaged history is put aside rather than written over.
            std::fs::rename(&self.0, self.0.with_extension("damaged"))
                .map(|()| Vec::new())
                .map_err(|e| e.to_string())
        })?;
        visit.id = visits.last().map_or(0, |v| v.id) + 1;
        // Ids keep growing after a clear, so a session still running then
        // cannot be mistaken for a later one.
        visit.id = visit.id.max(now() << 10);
        let id = visit.id;
        visits.push(visit);
        let extra = visits.len().saturating_sub(MAX_VISITS);
        visits.drain(..extra);
        self.write(&visits)?;
        Ok(id)
    }

    fn change(&self, id: u64, change: impl FnOnce(&mut Visit)) -> Result<(), String> {
        let _one = changing();
        let mut visits = self.read()?;
        // Cleared or pushed out meanwhile: nothing to do.
        let Some(visit) = visits.iter_mut().find(|v| v.id == id) else {
            return Ok(());
        };
        change(visit);
        self.write(&visits)
    }

    /// Something more was allowed during the session.
    pub fn widen(&self, id: u64, access: Access) -> Result<(), String> {
        self.change(id, |v| {
            v.allowed.control |= access.control;
            v.allowed.clipboard |= access.clipboard;
            v.allowed.files |= access.files;
        })
    }

    pub fn end(&self, id: u64) -> Result<(), String> {
        self.change(id, |v| v.ended = Some(now()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visit(address: &str) -> Visit {
        Visit {
            id: 0,
            address: address.into(),
            number: None,
            name: None,
            started: now(),
            ended: None,
            allowed: Access::default(),
            how: How::Accepted,
        }
    }

    #[test]
    fn the_history_is_bounded_private_and_survives_damage() {
        let dir = std::env::temp_dir().join(format!("history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let history = History::new(dir.clone());
        let mut last = 0;
        for n in 0..MAX_VISITS + 5 {
            let id = history.start(visit(&n.to_string())).unwrap();
            assert!(id > last);
            last = id;
        }
        let visits = history.list().unwrap();
        assert_eq!(visits.len(), MAX_VISITS);
        assert_eq!(
            visits[0].address,
            (MAX_VISITS + 4).to_string(),
            "newest first"
        );
        history.end(last).unwrap();
        assert!(history.list().unwrap()[0].ended.is_some());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("history.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        history.clear().unwrap();
        assert!(history.list().unwrap().is_empty());

        std::fs::write(dir.join("history.json"), "[{").unwrap();
        assert!(history.list().is_err());
        history.start(visit("after")).unwrap();
        assert_eq!(history.list().unwrap().len(), 1);
        let aside = std::fs::read_to_string(dir.join("history.damaged")).unwrap();
        assert_eq!(aside, "[{");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
