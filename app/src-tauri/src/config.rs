//! Settings on disk: identity, unattended access and saved computers.
//!
//! Stored as JSON in the operating system's app-config folder, readable by its
//! owner only. Secret keys and saved passwords go in the keystore where there is
//! one (see `secrets`); otherwise they are in this file, and whoever reads it
//! can impersonate this computer.
//!
//! The host's unattended password is stored as an argon2 hash, never in
//! plaintext. Passwords saved for other computers have to be replayed, so they
//! are recoverable, but they never reach the web view (see [`SavedPeerView`]).

use crate::secrets::Vault;
use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::Argon2;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// Minimum unattended password length. A computer's address does not change, so
/// a short password can be tried again and again (see also `auth`).
pub const MIN_PASSWORD_LEN: usize = 8;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct SavedPeer {
    pub id: String,
    pub label: String,
    /// Credential for the remote host's unattended access. Stays Rust-side.
    #[serde(default)]
    pub password: Option<String>,
    /// A name the person gave this computer.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub favorite: bool,
}

/// What the frontend is allowed to see about a saved peer — deliberately no
/// password field, so credentials never reach the webview.
#[derive(Serialize)]
pub struct SavedPeerView {
    pub id: String,
    pub label: String,
    pub name: String,
    pub favorite: bool,
    pub has_password: bool,
}

impl From<&SavedPeer> for SavedPeerView {
    fn from(p: &SavedPeer) -> Self {
        Self {
            id: p.id.clone(),
            label: p.label.clone(),
            name: p.name.clone(),
            favorite: p.favorite,
            has_password: p.password.is_some(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    /// base64 of the 32-byte iroh secret key (our stable identity).
    #[serde(default)]
    pub secret_key: Option<String>,
    #[serde(default)]
    pub unattended_enabled: bool,
    /// Legacy plaintext password from older builds. Migrated to
    /// `unattended_password_hash` on load and then cleared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unattended_password: Option<String>,
    /// argon2 PHC string of the unattended password.
    #[serde(default)]
    pub unattended_password_hash: Option<String>,
    #[serde(default)]
    pub saved_peers: Vec<SavedPeer>,
    /// Our own server (relay). `None` uses n0's public relays and discovery.
    #[serde(default, alias = "relay_url", skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// base64 of the 32-byte ML-DSA seed (our post-quantum identity).
    #[serde(default)]
    pub pq_seed: Option<String>,
    /// Whether other computers may ask to connect.
    #[serde(default = "yes")]
    pub accepting: bool,
    /// What viewers may do: always with a password, preselected when asked.
    #[serde(default)]
    pub access: crate::protocol::Access,
    /// Addresses of computers the person has marked as trusted.
    #[serde(default)]
    pub trusted: Vec<String>,
    /// Which of the trusted computers come in without anybody being asked and
    /// without a password. Read it with [`Config::lets_in_alone`].
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unasked: BTreeSet<String>,
    /// Refuse everyone else, with or without the password.
    #[serde(default)]
    pub only_trusted: bool,
    /// Addresses of computers that have been let in, newest last. They, and the
    /// trusted ones, may see whether this computer is online.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted: Vec<String>,
    /// Tell nobody whether this computer is online.
    #[serde(default)]
    pub hide_online: bool,
    /// Secret for authenticator codes; password access then needs one.
    #[serde(default)]
    pub two_factor: Option<String>,
    /// Whether computers on the same network may find this one.
    #[serde(default)]
    pub discoverable: bool,
    /// Computers refused without asking.
    #[serde(default)]
    pub blocked: Vec<Blocked>,
    /// What each trusted computer was last allowed, by address.
    #[serde(default)]
    pub permissions: std::collections::BTreeMap<String, crate::protocol::Access>,
    /// Which secrets are in the keystore and not in this file.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub vaulted: BTreeSet<String>,
    /// What this file's keystore entries are filed under, so that a file
    /// started afresh never overwrites the entries of one set aside.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
}

const TRANSPORT_KEY: &str = "transport-key";
const IDENTITY_SEED: &str = "identity-seed";
const TWO_FACTOR: &str = "two-factor";
/// Enough to sign in with, so as secret as the password it was made from.
const VERIFIER: &str = "password-verifier";
const PEER: &str = "peer:";

fn random_id() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    data_encoding::HEXLOWER.encode(&bytes)
}

/// A computer the person has blocked.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Blocked {
    pub address: String,
    #[serde(default)]
    pub number: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    /// Unix seconds.
    pub since: u64,
}

fn yes() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            secret_key: None,
            unattended_enabled: false,
            unattended_password: None,
            unattended_password_hash: None,
            saved_peers: Vec::new(),
            server: None,
            pq_seed: None,
            accepting: true,
            access: Default::default(),
            trusted: Vec::new(),
            unasked: Default::default(),
            only_trusted: false,
            accepted: Vec::new(),
            hide_online: false,
            two_factor: None,
            discoverable: false,
            blocked: Vec::new(),
            permissions: Default::default(),
            vaulted: Default::default(),
            vault_id: None,
        }
    }
}

impl Config {
    /// Every secret, under the name it has in a keystore.
    fn secrets(&mut self) -> Vec<(String, &mut Option<String>)> {
        let mut all = vec![
            (TRANSPORT_KEY.to_string(), &mut self.secret_key),
            (IDENTITY_SEED.to_string(), &mut self.pq_seed),
            (TWO_FACTOR.to_string(), &mut self.two_factor),
            (VERIFIER.to_string(), &mut self.unattended_password_hash),
        ];
        all.extend(
            self.saved_peers
                .iter_mut()
                .map(|p| (format!("{PEER}{}", p.id), &mut p.password)),
        );
        all
    }

    /// Note a computer as let in.
    pub fn accept(&mut self, address: &str) {
        self.accepted.retain(|a| a != address);
        self.accepted.push(address.to_string());
        let extra = self
            .accepted
            .len()
            .saturating_sub(crate::directory::MAX_PRESENCE);
        self.accepted.drain(..extra);
    }

    /// Whether this computer comes in with nobody asked. The address is both of
    /// its keys, so it has to have proved both.
    pub fn lets_in_alone(&self, address: &str) -> bool {
        self.unasked.contains(address) && self.trusted.iter().any(|t| t == address)
    }

    /// Take back everything given to this computer. Trusting it again later
    /// starts afresh.
    pub fn distrust(&mut self, address: &str) {
        self.trusted.retain(|t| t != address);
        self.unasked.remove(address);
        self.accepted.retain(|t| t != address);
        self.permissions.remove(address);
    }

    /// The tags of the computers that may see that this one is online: the
    /// trusted ones, then those let in, newest first. Nobody while connections
    /// are off or this is switched off.
    pub fn watchers(&self) -> Vec<String> {
        if !self.accepting || self.hide_online {
            return Vec::new();
        }
        let let_in = self
            .accepted
            .iter()
            .rev()
            .filter(|a| !self.only_trusted || self.trusted.contains(a));
        let mut tags = Vec::new();
        for address in self.trusted.iter().chain(let_in) {
            let Ok(address) = address.parse::<crate::identity::Address>() else {
                continue;
            };
            let tag = crate::identity::presence_tag(&address);
            if !self.blocks(&address) && !tags.contains(&tag) {
                tags.push(tag);
            }
            if tags.len() == crate::directory::MAX_PRESENCE {
                break;
            }
        }
        tags
    }

    /// Blocked by either half of its address, so changing one is not enough.
    pub fn blocks(&self, computer: &crate::identity::Address) -> bool {
        self.blocked.iter().any(|b| {
            match b.address.parse::<crate::identity::Address>() {
                Ok(b) => b.id == computer.id || b.fingerprint == computer.fingerprint,
                // Written by an earlier version: its id still says who.
                Err(_) => crate::identity::id_in(&b.address) == Some(computer.id),
            }
        })
    }

    /// Whether an unattended password is set (in either form).
    pub fn has_unattended_password(&self) -> bool {
        self.unattended_password_hash.is_some() || self.unattended_password.is_some()
    }

    /// Replace the unattended password with the argon2 hash of `plain`.
    pub fn set_unattended_password(&mut self, plain: &str) -> Result<(), String> {
        let salt = SaltString::generate(&mut OsRng);
        let phc = Argon2::default()
            .hash_password(plain.as_bytes(), &salt)
            .map_err(|e| format!("hashing password failed: {e}"))?
            .to_string();
        self.unattended_password_hash = Some(phc);
        self.unattended_password = None; // drop any legacy plaintext
        Ok(())
    }
}

/// One read-modify-write at a time.
static CHANGING: Mutex<()> = Mutex::new(());

fn changing() -> MutexGuard<'static, ()> {
    CHANGING.lock().unwrap_or_else(|e| e.into_inner())
}

/// Where the config lives.
#[derive(Clone)]
pub struct Store {
    file: PathBuf,
    /// Where secrets go. Without one they stay in the file.
    vault: Option<Arc<dyn Vault>>,
}

impl Store {
    /// Everything in the file: tests, the simulation, and computers without a
    /// keystore.
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self {
            file: dir.as_ref().join("config.json"),
            vault: None,
        }
    }

    /// Like [`Store::new`], with the secrets kept in `vault`.
    pub fn with_vault(dir: impl AsRef<Path>, vault: Arc<dyn Vault>) -> Self {
        Self {
            vault: Some(vault),
            ..Self::new(dir)
        }
    }

    /// The folder that holds the keys and settings; viewers must not reach it.
    pub fn dir(&self) -> PathBuf {
        self.file.parent().unwrap_or(&self.file).to_path_buf()
    }

    fn unreadable(&self, why: String) -> String {
        format!(
            "The settings file {} cannot be read ({why}). It was left as it is.",
            self.file.display()
        )
    }

    /// The file and the keystore together, changing nothing.
    fn read(&self) -> Result<Config, String> {
        let bytes = match std::fs::read(&self.file) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
            Err(e) => return Err(self.unreadable(e.to_string())),
        };
        if bytes.is_empty() {
            return Ok(Config::default()); // nothing to lose
        }
        let mut cfg: Config =
            serde_json::from_slice(&bytes).map_err(|e| self.unreadable(e.to_string()))?;
        self.unseal(&mut cfg).map_err(|e| self.unreadable(e))?;
        Ok(cfg)
    }

    /// Fill in what the keystore holds. A key that cannot be had is an error,
    /// never a reason to make another.
    fn unseal(&self, cfg: &mut Config) -> Result<(), String> {
        let vaulted = cfg.vaulted.clone();
        if vaulted.is_empty() {
            return Ok(());
        }
        let vault = self
            .vault
            .as_ref()
            .ok_or("its keys are in this computer's keystore, which this copy does not use")?;
        let id = cfg.vault_id.clone().unwrap_or_default();
        for (name, slot) in cfg.secrets() {
            if slot.is_some() || !vaulted.contains(&name) {
                continue;
            }
            *slot = vault.get(&format!("{id}/{name}")).map_err(|e| {
                format!("the keystore did not give up a secret: {e}. Start the app again")
            })?;
            // A saved password that is gone is only forgotten.
            if slot.is_none() && !name.starts_with(PEER) {
                return Err("a key is missing from the keystore".into());
            }
        }
        Ok(())
    }

    /// What goes in the file: each secret is taken out only once the keystore
    /// has it and has given it back.
    fn seal(&self, cfg: &Config) -> Config {
        let mut file = cfg.clone();
        let Some(vault) = &self.vault else {
            return file;
        };
        let id = file.vault_id.get_or_insert_with(random_id).clone();
        let mut vaulted = BTreeSet::new();
        for (name, slot) in file.secrets() {
            let Some(value) = slot.as_deref() else {
                continue;
            };
            let entry = format!("{id}/{name}");
            let kept = vault.set(&entry, value).is_ok()
                && vault.get(&entry).is_ok_and(|v| v.as_deref() == Some(value));
            if kept {
                *slot = None;
                vaulted.insert(name);
            }
        }
        file.vaulted = vaulted;
        file
    }

    fn write(&self, file: &Config) -> Result<(), String> {
        if let Some(dir) = self.file.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_vec_pretty(file).map_err(|e| e.to_string())?;
        write_private(&self.file, &json)
    }

    /// The config, the default if there is none yet, or why it cannot be read.
    /// Migrates what an earlier version left in the file.
    pub fn try_load(&self) -> Result<Config, String> {
        let _one = changing();
        let mut cfg = self.read()?;
        if let Some(plain) = cfg.unattended_password.clone() {
            if cfg.set_unattended_password(&plain).is_ok() {
                let _ = self.save(&cfg); // best-effort; verification works either way
            }
        } else if self.vault.is_some() {
            let has_secrets = cfg.secrets().iter().any(|(_, slot)| slot.is_some());
            if has_secrets {
                let file = self.seal(&cfg);
                // Written only if something newly moved, not every time.
                if !file.vaulted.is_subset(&cfg.vaulted) && self.write(&file).is_ok() {
                    cfg.vaulted = file.vaulted;
                    cfg.vault_id = file.vault_id;
                }
            }
        }
        Ok(cfg)
    }

    /// For reading only. An unreadable config accepts nobody.
    pub fn load(&self) -> Config {
        self.try_load().unwrap_or_else(|_| Config {
            accepting: false,
            ..Config::default()
        })
    }

    /// Persist with owner-only permissions.
    pub fn save(&self, cfg: &Config) -> Result<(), String> {
        let file = self.seal(cfg);
        self.write(&file)?;
        // Only now that the file no longer refers to them.
        if let (Some(vault), Some(id)) = (&self.vault, &cfg.vault_id) {
            for name in cfg.vaulted.difference(&file.vaulted) {
                let _ = vault.delete(&format!("{id}/{name}"));
            }
        }
        Ok(())
    }

    /// Read-modify-write. `f` must not use the store itself.
    pub fn update(&self, f: impl FnOnce(&mut Config)) -> Result<(), String> {
        let _one = changing();
        let mut cfg = self.read()?;
        f(&mut cfg);
        self.save(&cfg)
    }

    /// Turn password access on or off, optionally setting the password.
    pub fn set_unattended(&self, enabled: bool, password: Option<String>) -> Result<(), String> {
        let password = password.filter(|p| !p.is_empty());
        if password
            .as_ref()
            .is_some_and(|p| p.chars().count() < MIN_PASSWORD_LEN)
        {
            return Err(format!("Use at least {MIN_PASSWORD_LEN} characters."));
        }
        let _one = changing();
        let mut cfg = self.read()?;
        if enabled && password.is_none() && !cfg.has_unattended_password() {
            return Err("Set a password first.".into());
        }
        cfg.unattended_enabled = enabled;
        if let Some(password) = password {
            cfg.set_unattended_password(&password)?;
        }
        self.save(&cfg)
    }

    /// Both long-term keys, created and saved on first use.
    pub fn keys(&self) -> Result<([u8; 32], [u8; 32]), String> {
        let _one = changing();
        let mut cfg = self.read()?;
        let mut changed = false;
        let mut get = |slot: &mut Option<String>| -> Result<[u8; 32], String> {
            if let Some(text) = slot {
                return data_encoding::BASE64
                    .decode(text.as_bytes())
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| "the stored key is damaged".to_string());
            }
            let key = iroh::SecretKey::generate().to_bytes();
            *slot = Some(data_encoding::BASE64.encode(&key));
            changed = true;
            Ok(key)
        };
        let transport = get(&mut cfg.secret_key)?;
        let identity = get(&mut cfg.pq_seed)?;
        if changed {
            self.save(&cfg)?;
        }
        Ok((transport, identity))
    }
}

/// A Windows access list (SDDL) giving the file to this person and the system,
/// and to nobody the folder would have let in.
#[cfg(any(test, windows))]
fn private_access(user: &str) -> String {
    // Protected (nothing inherited); full access for these two only.
    format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)")
}

/// Best effort: a disk without permissions keeps the file as the folder has it.
/// The user is named, not "the owner": a file made while running elevated is
/// owned by the administrators, which would shut the person out otherwise.
#[cfg(windows)]
fn restrict(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        GetTokenInformation, SetFileSecurityW, TokenUser, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn user() -> Option<String> {
        // Aligned for the structure written into it, with room for any SID.
        let mut buffer = [0u64; 64];
        let mut token = HANDLE::default();
        // SAFETY: valid places to write to; the token is closed below.
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
            let mut length = 0;
            let read = GetTokenInformation(
                token,
                TokenUser,
                Some(buffer.as_mut_ptr().cast()),
                std::mem::size_of_val(&buffer) as u32,
                &mut length,
            );
            let _ = CloseHandle(token);
            read.ok()?;
            let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
            let mut text = PWSTR::null();
            ConvertSidToStringSidW(user.User.Sid, &mut text).ok()?;
            let owned = text.to_string().ok();
            LocalFree(Some(HLOCAL(text.0.cast())));
            owned
        }
    }

    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain([0]).collect::<Vec<u16>>();
    let Some(user) = user() else { return };
    let access = wide(std::ffi::OsStr::new(&private_access(&user)));
    let path = wide(path.as_os_str());
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: both strings end in zero; the descriptor is freed after use.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(access.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
        .is_err()
        {
            return;
        }
        let _ = SetFileSecurityW(
            PCWSTR(path.as_ptr()),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        LocalFree(Some(HLOCAL(descriptor.0)));
    }
}

/// Replace a file, readable only by its owner: the secret key lives here. The
/// new content is written beside it and renamed over it, so a crash leaves the
/// old file or the new one, never part of one.
pub(crate) fn write_private(p: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    static NEXT: AtomicU64 = AtomicU64::new(0);

    // A linked file is replaced where it really is.
    let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let mut name = p.file_name().unwrap_or_default().to_os_string();
    name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let temporary = p.with_file_name(name);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = opts
        .open(&temporary)
        .and_then(|mut f| {
            // Before anything secret is in it; renaming keeps it.
            #[cfg(windows)]
            restrict(&temporary);
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&temporary, &p));
    written.map_err(|e| {
        let _ = std::fs::remove_file(&temporary);
        e.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(cfg: &Config, candidate: &str) -> bool {
        cfg.unattended_password_hash
            .as_deref()
            .and_then(crate::password::stored)
            .is_some_and(|s| crate::password::derive(candidate, &s.salt).unwrap() == s.secret)
    }

    #[test]
    fn password_is_stored_only_as_a_hash() {
        let mut cfg = Config::default();
        assert!(!cfg.has_unattended_password());
        cfg.set_unattended_password("correct horse").unwrap();
        assert!(matches(&cfg, "correct horse"));
        assert!(!matches(&cfg, "wrong horse"));
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("correct horse"));
    }

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("config-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn an_unreadable_config_is_never_overwritten() {
        let dir = folder("damaged");
        let store = Store::new(&dir);
        std::fs::write(dir.join("config.json"), "{\"secret_key\": \"abc").unwrap();
        assert!(store.try_load().is_err());
        assert!(!store.load().accepting, "fails closed");
        assert!(store.update(|c| c.accepting = true).is_err());
        assert!(store.keys().is_err());
        assert!(store.set_unattended(false, None).is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("config.json")).unwrap(),
            "{\"secret_key\": \"abc"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn saving_replaces_the_file_whole() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = folder("atomic");
        let store = Store::new(&dir);
        store.update(|c| c.accepting = false).unwrap();
        let file = dir.join("config.json");
        let before = std::fs::metadata(&file).unwrap().ino();
        store.update(|c| c.only_trusted = true).unwrap();
        let after = std::fs::metadata(&file).unwrap();
        assert_ne!(before, after.ino(), "written beside, then renamed over");
        assert_eq!(after.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no leftovers");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_a_trusted_computer_comes_in_alone_and_distrust_takes_it_back() {
        let mut cfg = Config::default();
        cfg.unasked.insert("a".into());
        assert!(!cfg.lets_in_alone("a"), "not trusted");
        cfg.trusted.push("a".into());
        cfg.trusted.push("b".into());
        assert!(cfg.lets_in_alone("a"));
        assert!(!cfg.lets_in_alone("b"));
        cfg.distrust("a");
        cfg.trusted.push("a".into());
        assert!(!cfg.lets_in_alone("a"), "trusted again, it is asked about");
        // Settings written before this existed let nobody in alone.
        let old: Config = serde_json::from_str(r#"{"trusted":["a"]}"#).unwrap();
        assert!(!old.lets_in_alone("a"));
    }

    #[test]
    fn peer_view_drops_the_password() {
        let peer = SavedPeer {
            id: "abc".into(),
            label: "Work laptop".into(),
            password: Some("hunter2".into()),
            name: String::new(),
            favorite: true,
        };
        let view = SavedPeerView::from(&peer);
        assert!(view.has_password);
        let json = serde_json::to_string(&view).unwrap();
        assert!(
            !json.contains("hunter2"),
            "view must not carry the password"
        );
    }

    use std::collections::HashMap;

    /// A keystore in memory. It can refuse, or lose what it is given.
    #[derive(Default)]
    struct Fake {
        held: Mutex<HashMap<String, String>>,
        refuses: std::sync::atomic::AtomicBool,
        loses: std::sync::atomic::AtomicBool,
    }

    impl Vault for Fake {
        fn get(&self, name: &str) -> Result<Option<String>, String> {
            if self.refuses.load(Ordering::SeqCst) {
                return Err("denied".into());
            }
            Ok(self.held.lock().unwrap().get(name).cloned())
        }
        fn set(&self, name: &str, value: &str) -> Result<(), String> {
            if self.refuses.load(Ordering::SeqCst) {
                return Err("denied".into());
            }
            if !self.loses.load(Ordering::SeqCst) {
                self.held.lock().unwrap().insert(name.into(), value.into());
            }
            Ok(())
        }
        fn delete(&self, name: &str) -> Result<(), String> {
            self.held.lock().unwrap().remove(name);
            Ok(())
        }
    }

    const PEER_PASSWORD: &str = "peer password 42";

    /// Settings as an earlier version left them: everything in the file.
    fn old_settings(dir: &Path) -> (Config, Vec<String>) {
        let store = Store::new(dir);
        store.keys().unwrap();
        store
            .set_unattended(true, Some("correct horse".into()))
            .unwrap();
        store
            .update(|c| {
                c.two_factor = Some("TWOFACTORSECRET".into());
                c.saved_peers.push(SavedPeer {
                    id: "abc".into(),
                    password: Some(PEER_PASSWORD.into()),
                    ..Default::default()
                });
            })
            .unwrap();
        let cfg = store.load();
        let secrets = [
            &cfg.secret_key,
            &cfg.pq_seed,
            &cfg.two_factor,
            &cfg.unattended_password_hash,
            &cfg.saved_peers[0].password,
        ]
        .map(|s| s.clone().unwrap())
        .to_vec();
        (cfg, secrets)
    }

    fn written(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("config.json")).unwrap()
    }

    fn same_secrets(a: &Config, b: &Config) {
        assert_eq!(a.secret_key, b.secret_key);
        assert_eq!(a.pq_seed, b.pq_seed);
        assert_eq!(a.two_factor, b.two_factor);
        assert_eq!(a.unattended_password_hash, b.unattended_password_hash);
        assert_eq!(a.saved_peers[0].password, b.saved_peers[0].password);
    }

    #[test]
    fn secrets_move_from_the_file_to_the_keystore() {
        let dir = folder("vaulted");
        let (before, secrets) = old_settings(&dir);
        let vault = Arc::new(Fake::default());
        let store = Store::with_vault(&dir, vault.clone());
        same_secrets(&store.try_load().unwrap(), &before);
        let file = written(&dir);
        for secret in &secrets {
            assert!(
                !file.contains(secret.as_str()),
                "{secret} is still in {file}"
            );
        }
        assert_eq!(vault.held.lock().unwrap().len(), secrets.len());
        // Read back by a new run, and after a change.
        let store = Store::with_vault(&dir, vault.clone());
        store.update(|c| c.accepting = false).unwrap();
        same_secrets(&store.load(), &before);
        // Without the keystore, nothing is made up in their place.
        assert!(Store::new(&dir).keys().is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_keystore_that_refuses_or_loses_leaves_the_file_as_the_keeper() {
        for loses in [false, true] {
            let dir = folder(if loses { "losing" } else { "refusing" });
            let (before, _) = old_settings(&dir);
            let vault = Arc::new(Fake::default());
            vault.refuses.store(!loses, Ordering::SeqCst);
            vault.loses.store(loses, Ordering::SeqCst);
            let store = Store::with_vault(&dir, vault);
            same_secrets(&store.try_load().unwrap(), &before);
            store.update(|c| c.accepting = false).unwrap();
            same_secrets(&Store::new(&dir).try_load().unwrap(), &before);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn keys_are_never_replaced_while_the_keystore_cannot_give_them() {
        let dir = folder("locked");
        let vault = Arc::new(Fake::default());
        let store = Store::with_vault(&dir, vault.clone());
        let keys = store.keys().unwrap();
        assert!(!written(&dir).contains(&data_encoding::BASE64.encode(&keys.0)));
        let file = written(&dir);

        vault.refuses.store(true, Ordering::SeqCst);
        assert!(store.keys().is_err());
        assert!(!store.load().accepting, "fails closed");
        vault.refuses.store(false, Ordering::SeqCst);
        // Entries gone altogether are no reason to make new ones either.
        let held = std::mem::take(&mut *vault.held.lock().unwrap());
        assert!(store.keys().is_err());
        assert!(store.update(|c| c.accepting = false).is_err());
        assert_eq!(written(&dir), file);
        *vault.held.lock().unwrap() = held;
        assert_eq!(store.keys().unwrap(), keys);

        // Started afresh beside the old file, the old entries stay.
        std::fs::rename(dir.join("config.json"), dir.join("old.json")).unwrap();
        assert_ne!(store.keys().unwrap(), keys);
        std::fs::rename(dir.join("old.json"), dir.join("config.json")).unwrap();
        assert_eq!(store.keys().unwrap(), keys);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_is_forgotten_leaves_the_keystore() {
        let dir = folder("forgotten");
        old_settings(&dir);
        let vault = Arc::new(Fake::default());
        let store = Store::with_vault(&dir, vault.clone());
        store.try_load().unwrap();
        let count = vault.held.lock().unwrap().len();
        store
            .update(|c| {
                c.two_factor = None;
                c.saved_peers.clear();
            })
            .unwrap();
        assert_eq!(vault.held.lock().unwrap().len(), count - 2);
        assert_eq!(store.try_load().unwrap().two_factor, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn windows_files_are_given_to_this_person_and_the_system_only() {
        assert_eq!(
            private_access("S-1-5-21-1-2-3-1001"),
            "D:P(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;SY)"
        );
    }
}
