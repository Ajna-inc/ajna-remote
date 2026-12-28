//! Where secrets are kept: the operating system's keystore on macOS and Windows.
//!
//! Only the running app asks for [`system`]. A [`crate::config::Store`] made
//! with `Store::new` keeps everything in its file, so tests and the simulation
//! never reach a real keystore.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// A place for named secrets.
pub trait Vault: Send + Sync {
    /// `None` if there is no such entry; an error if it cannot be told.
    fn get(&self, name: &str) -> Result<Option<String>, String>;
    fn set(&self, name: &str, value: &str) -> Result<(), String>;
    /// Removing what is not there is not an error.
    fn delete(&self, name: &str) -> Result<(), String>;
}

/// Asks the keystore once for each name. The settings are read every second,
/// and a keystore may show the person a question each time it is asked. A
/// refusal is remembered too, until the app is started again, and after a
/// refused write nothing more is written.
pub struct Cached<V> {
    inner: V,
    known: Mutex<HashMap<String, Result<Option<String>, String>>>,
    refused: Mutex<Option<String>>,
}

impl<V: Vault> Cached<V> {
    pub fn new(inner: V) -> Self {
        Self {
            inner,
            known: Default::default(),
            refused: Default::default(),
        }
    }

    fn known(&self) -> std::sync::MutexGuard<'_, HashMap<String, Result<Option<String>, String>>> {
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl<V: Vault> Vault for Cached<V> {
    fn get(&self, name: &str) -> Result<Option<String>, String> {
        self.known()
            .entry(name.to_string())
            .or_insert_with(|| self.inner.get(name))
            .clone()
    }

    /// What was written is forgotten, so that reading it back asks the keystore.
    fn set(&self, name: &str, value: &str) -> Result<(), String> {
        let mut known = self.known();
        match known.get(name) {
            Some(Ok(Some(old))) if old == value => return Ok(()),
            Some(Err(e)) => return Err(e.clone()),
            _ => {}
        }
        let mut refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = refused.as_ref() {
            return Err(e.clone());
        }
        match self.inner.set(name, value) {
            Ok(()) => {
                known.remove(name);
                Ok(())
            }
            Err(e) => {
                *refused = Some(e.clone());
                Err(e)
            }
        }
    }

    fn delete(&self, name: &str) -> Result<(), String> {
        self.known().remove(name);
        self.inner.delete(name)
    }
}

/// The login keychain on macOS, the Credential Manager on Windows.
#[cfg(any(target_os = "macos", target_os = "windows"))]
struct Keystore;

#[cfg(any(target_os = "macos", target_os = "windows"))]
impl Keystore {
    fn entry(name: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new("inc.ajna.remote", name).map_err(|e| e.to_string())
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
impl Vault for Keystore {
    fn get(&self, name: &str) -> Result<Option<String>, String> {
        match Self::entry(name)?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn set(&self, name: &str, value: &str) -> Result<(), String> {
        Self::entry(name)?
            .set_password(value)
            .map_err(|e| e.to_string())
    }

    fn delete(&self, name: &str) -> Result<(), String> {
        match Self::entry(name)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// This computer's keystore, or `None` where there is none we use.
pub fn system() -> Option<Arc<dyn Vault>> {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        static SYSTEM: std::sync::OnceLock<Arc<dyn Vault>> = std::sync::OnceLock::new();
        Some(
            SYSTEM
                .get_or_init(|| Arc::new(Cached::new(Keystore)))
                .clone(),
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Counts what reaches the keystore. `false` refuses everything.
    struct Counted(bool, AtomicUsize);

    impl Vault for Counted {
        fn get(&self, _: &str) -> Result<Option<String>, String> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.then(|| Some("v".into())).ok_or("denied".into())
        }
        fn set(&self, _: &str, _: &str) -> Result<(), String> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.then_some(()).ok_or("denied".into())
        }
        fn delete(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn a_keystore_is_asked_once_even_when_it_refuses() {
        for works in [true, false] {
            let cached = Cached::new(Counted(works, AtomicUsize::new(0)));
            for _ in 0..5 {
                assert_eq!(cached.get("a").is_ok(), works);
                assert_eq!(cached.set("a", "v").is_ok(), works);
            }
            assert_eq!(cached.inner.1.load(Ordering::SeqCst), 1, "{works}");
            // Refused once, no other name is tried.
            if !works {
                assert!(cached.set("b", "v").is_err() && cached.set("c", "v").is_err());
                assert_eq!(cached.inner.1.load(Ordering::SeqCst), 2);
                assert!(cached.set("d", "v").is_err());
                assert_eq!(cached.inner.1.load(Ordering::SeqCst), 2);
            }
        }
    }
}
