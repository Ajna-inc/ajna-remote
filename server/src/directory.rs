//! Short numbers for computers: `number -> (endpoint id, identity fingerprint)`.
//!
//! Registrations are signed with both of the computer's keys, Ed25519 and
//! ML-DSA-65, and the answers with both of the server's (see `identity`).
//!
//! The server is still **not trusted** with this. It could answer with the wrong
//! computer, so the apps confirm identity themselves the first time (a computer
//! code, or a check code both people confirm) and pin it afterwards.

use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::signed::{Envelope, is_hex};

/// How far a computer's clock may be off when registering.
pub(crate) const CLOCK_SKEW: u64 = 600;
/// Numbers not refreshed for this long are freed.
const EXPIRY: u64 = 90 * 24 * 3600;
const MAX_ENTRIES: usize = 100_000;
/// Lookups per second across everyone; slows walking through numbers.
const LOOKUP_RATE: f64 = 20.0;
/// New computers per second across everyone.
const NEW_RATE: f64 = 5.0;
/// Lookups per second from one address, so one client cannot use up everyone's.
const CLIENT_LOOKUP_RATE: f64 = 5.0;
/// New computers per second from one address.
const CLIENT_NEW_RATE: f64 = 1.0;
/// Registrations whose signatures are checked, per second, in all and from one
/// address.
const VERIFY_RATE: f64 = 20.0;
const CLIENT_VERIFY_RATE: f64 = 2.0;
/// Addresses remembered for those limits.
const MAX_CLIENTS_TRACKED: usize = 10_000;

#[derive(Clone)]
struct Entry {
    id: String,
    fingerprint: String,
    seen: u64,
}

/// One line of the numbers file, if it is whole.
fn parse(line: &[u8]) -> Option<(u64, Entry)> {
    let parts: Vec<&str> = std::str::from_utf8(line).ok()?.split(' ').collect();
    let [number, id, fingerprint, seen] = parts[..] else {
        return None;
    };
    hex_bytes::<32>(id)?;
    hex_bytes::<32>(fingerprint)?;
    Some((
        number.parse().ok()?,
        Entry {
            id: id.to_string(),
            fingerprint: fingerprint.to_string(),
            seen: seen.parse().ok()?,
        },
    ))
}

pub(crate) struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    pub(crate) fn new(rate: f64) -> Self {
        Self::with_burst(rate, rate * 4.0)
    }

    pub(crate) fn with_burst(rate: f64, burst: f64) -> Self {
        Self {
            rate,
            burst,
            tokens: burst,
            last: Instant::now(),
        }
    }

    /// Unused long enough that forgetting it changes nothing.
    fn idle(&self) -> bool {
        self.last.elapsed().as_secs_f64() * self.rate >= self.burst
    }

    pub(crate) fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens =
            (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate).min(self.burst);
        self.last = now;
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

/// What limits count as one caller.
pub(crate) fn address_key(from: IpAddr) -> u128 {
    match from.to_canonical() {
        IpAddr::V4(a) => u128::from(a.to_bits()),
        // One household or server has at least a /64.
        IpAddr::V6(a) => a.to_bits() >> 64 << 64,
    }
}

/// A bucket for each address.
pub(crate) struct PerClient {
    rate: f64,
    burst: f64,
    buckets: HashMap<u128, Bucket>,
}

impl PerClient {
    pub(crate) fn new(rate: f64) -> Self {
        Self::with_burst(rate, rate * 4.0)
    }

    pub(crate) fn with_burst(rate: f64, burst: f64) -> Self {
        Self {
            rate,
            burst,
            buckets: HashMap::new(),
        }
    }

    /// Unknown addresses are only held to the limit for everyone.
    pub(crate) fn take(&mut self, from: Option<IpAddr>) -> bool {
        let Some(from) = from else { return true };
        let key = address_key(from);
        if self.buckets.len() >= MAX_CLIENTS_TRACKED && !self.buckets.contains_key(&key) {
            self.buckets.retain(|_, b| !b.idle());
            if self.buckets.len() >= MAX_CLIENTS_TRACKED {
                self.buckets.clear();
            }
        }
        let (rate, burst) = (self.rate, self.burst);
        self.buckets
            .entry(key)
            .or_insert_with(|| Bucket::with_burst(rate, burst))
            .take()
    }
}

struct Inner {
    by_number: HashMap<u64, Entry>,
    by_id: HashMap<String, u64>,
    lookups: Bucket,
    newcomers: Bucket,
    client_lookups: PerClient,
    client_newcomers: PerClient,
    verifications: Bucket,
    client_verifications: PerClient,
}

pub struct Directory {
    inner: Mutex<Inner>,
    file: Option<PathBuf>,
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn hex_bytes<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// The document a computer signs to claim its entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    #[serde(rename = "type")]
    kind: String,
    id: String,
    fingerprint: String,
    time: u64,
}

/// What a number stands for.
#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    pub number: String,
    pub id: String,
    pub fingerprint: String,
}

impl Directory {
    pub fn new(file: Option<PathBuf>) -> Self {
        let mut inner = Inner {
            by_number: HashMap::new(),
            by_id: HashMap::new(),
            lookups: Bucket::new(LOOKUP_RATE),
            newcomers: Bucket::new(NEW_RATE),
            client_lookups: PerClient::new(CLIENT_LOOKUP_RATE),
            client_newcomers: PerClient::new(CLIENT_NEW_RATE),
            verifications: Bucket::new(VERIFY_RATE),
            client_verifications: PerClient::with_burst(CLIENT_VERIFY_RATE, 16.0),
        };
        // One line per change: number id fingerprint seen. Later lines win.
        // A damaged line costs that line only.
        let (bytes, mut keep_old) = match file.as_ref().map(std::fs::read) {
            Some(Ok(bytes)) => (bytes, false),
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => {
                eprintln!("could not read the numbers file: {e}");
                // What is in it is unknown, so it is not written over.
                return Self {
                    inner: Mutex::new(inner),
                    file,
                };
            }
            _ => (Vec::new(), false),
        };
        for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            let Some((number, entry)) = parse(line) else {
                keep_old = true;
                continue;
            };
            if now().saturating_sub(entry.seen) > EXPIRY {
                continue;
            }
            inner.by_id.insert(entry.id.clone(), number);
            inner.by_number.insert(number, entry);
        }
        let directory = Self {
            inner: Mutex::new(inner),
            file,
        };
        // A file with anything unreadable in it is copied aside before the
        // rewrite; if that fails it is left as it is.
        if !keep_old || directory.set_aside() {
            directory.compact();
        } else if !bytes.ends_with(b"\n") {
            directory.add_to_file(b"\n");
        }
        directory
    }

    /// Keep a copy of the file under a name that is not yet taken.
    fn set_aside(&self) -> bool {
        let Some(file) = &self.file else { return false };
        let copied = (0..1000u32).find_map(|n| {
            let mut name = file.as_os_str().to_os_string();
            name.push(format!(".damaged-{}-{n}", now()));
            let copy = PathBuf::from(name);
            (!copy.exists()).then(|| std::fs::copy(file, &copy).map(|_| copy))
        });
        match copied {
            Some(Ok(copy)) => {
                eprintln!(
                    "unreadable lines in {}; the file as it was is in {}",
                    file.display(),
                    copy.display()
                );
                true
            }
            _ => {
                eprintln!(
                    "unreadable lines in {} and no copy could be made",
                    file.display()
                );
                false
            }
        }
    }

    fn compact(&self) {
        let (Some(file), Ok(inner)) = (&self.file, self.inner.lock()) else {
            return;
        };
        let text: String = inner
            .by_number
            .iter()
            .map(|(n, e)| format!("{n} {} {} {}\n", e.id, e.fingerprint, e.seen))
            .collect();
        // Written beside and renamed over, so a crash leaves a whole file.
        let mut temporary = file.as_os_str().to_os_string();
        temporary.push(".tmp");
        let written =
            std::fs::write(&temporary, text).and_then(|()| std::fs::rename(&temporary, file));
        if let Err(e) = written {
            eprintln!("could not write {}: {e}", file.display());
        }
    }

    fn add_to_file(&self, bytes: &[u8]) {
        let Some(file) = &self.file else { return };
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(file)
            .and_then(|mut f| f.write_all(bytes));
        if let Err(e) = written {
            eprintln!("could not write {}: {e}", file.display());
        }
    }

    fn append(&self, number: u64, entry: &Entry) {
        let line = format!(
            "{number} {} {} {}\n",
            entry.id, entry.fingerprint, entry.seen
        );
        self.add_to_file(line.as_bytes());
    }

    /// Claim or refresh a number. `body` is a registration signed with both of
    /// the computer's keys.
    pub fn register(&self, from: Option<IpAddr>, body: &[u8]) -> Result<Found, (u16, String)> {
        let bad = || (400, "bad request".to_string());
        let envelope: Envelope = serde_json::from_slice(body).map_err(|_| bad())?;
        let registration: Registration =
            serde_json::from_str(&envelope.document).map_err(|_| bad())?;
        let Registration {
            kind,
            id,
            fingerprint,
            time,
        } = registration;
        if kind != "screenshare/register/2"
            || id != envelope.id
            || !is_hex::<32>(&id)
            || !is_hex::<32>(&fingerprint)
        {
            return Err(bad());
        }
        if now().abs_diff(time) > CLOCK_SKEW {
            return Err((400, "clock is wrong".into()));
        }
        // Verifying costs more than anything else here, so it is limited first.
        {
            let Ok(mut inner) = self.inner.lock() else {
                return Err((500, "unavailable".into()));
            };
            if !inner.client_verifications.take(from) || !inner.verifications.take() {
                return Err((429, "busy, try again".into()));
            }
        }
        let signer = envelope
            .verify()
            .ok_or((403, "bad signature".to_string()))?;
        if HEXLOWER.encode(&Sha256::digest(&signer.mldsa_key)) != fingerprint {
            return Err((403, "fingerprint is not of this key".into()));
        }
        let (status, number) = self.claim(from, &id, &signer.id, &fingerprint);
        if status != 200 {
            return Err((status, number));
        }
        Ok(Found {
            number,
            id,
            fingerprint,
        })
    }

    /// Give `id`, which has proved it holds its key, its number.
    pub(crate) fn claim(
        &self,
        from: Option<IpAddr>,
        id: &str,
        id_bytes: &[u8; 32],
        fingerprint: &str,
    ) -> (u16, String) {
        let Ok(mut inner) = self.inner.lock() else {
            return (500, "unavailable".into());
        };
        let number = match inner.by_id.get(id) {
            Some(number) => {
                // The first ML-DSA key seen for an id stays with it: whoever
                // forges the classical key alone cannot move the entry.
                let other = inner
                    .by_number
                    .get(number)
                    .is_some_and(|e| e.fingerprint != fingerprint);
                if other {
                    return (409, "registered with another identity key".into());
                }
                *number
            }
            None => {
                // The address's own limit first, so that one over it does not
                // use up what everyone shares.
                if !inner.client_newcomers.take(from) || !inner.newcomers.take() {
                    return (429, "busy, try again".into());
                }
                if inner.by_number.len() >= MAX_ENTRIES {
                    let cutoff = now().saturating_sub(EXPIRY);
                    inner.by_number.retain(|_, e| e.seen > cutoff);
                    let kept: HashMap<String, u64> = inner
                        .by_number
                        .iter()
                        .map(|(n, e)| (e.id.clone(), *n))
                        .collect();
                    inner.by_id = kept;
                    if inner.by_number.len() >= MAX_ENTRIES {
                        return (503, "directory is full".into());
                    }
                }
                // Ten digits derived from the id, so it usually survives a lost file.
                (0u32..)
                    .map(|attempt| {
                        let digest =
                            Sha256::digest([&id_bytes[..], &attempt.to_be_bytes()].concat());
                        let n = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
                        1_000_000_000 + n % 9_000_000_000
                    })
                    .find(|n| !inner.by_number.contains_key(n))
                    .expect("a free number")
            }
        };
        let entry = Entry {
            id: id.to_string(),
            fingerprint: fingerprint.to_string(),
            seen: now(),
        };
        // Only write when something changes, or once a day to keep it alive.
        let stale = inner
            .by_number
            .get(&number)
            .is_none_or(|old| entry.seen - old.seen > 24 * 3600);
        inner.by_id.insert(entry.id.clone(), number);
        if stale {
            inner.by_number.insert(number, entry.clone());
            self.append(number, &entry);
        }
        (200, number.to_string())
    }

    /// Whether this computer has a number.
    /// Whether `id` has a number, with this identity key.
    pub(crate) fn registered_with(&self, id: &str, fingerprint: &str) -> bool {
        self.inner.lock().is_ok_and(|i| {
            i.by_id
                .get(id)
                .and_then(|number| i.by_number.get(number))
                .is_some_and(|e| e.fingerprint == fingerprint)
        })
    }

    pub(crate) fn id_of(&self, number: u64) -> Option<String> {
        let inner = self.inner.lock().ok()?;
        inner.by_number.get(&number).map(|e| e.id.clone())
    }

    pub fn lookup(&self, from: Option<IpAddr>, number: &str) -> Result<Found, (u16, String)> {
        let Ok(number) = number.parse::<u64>() else {
            return Err((400, "bad request".into()));
        };
        let Ok(mut inner) = self.inner.lock() else {
            return Err((500, "unavailable".into()));
        };
        if !inner.client_lookups.take(from) || !inner.lookups.take() {
            return Err((429, "busy, try again".into()));
        }
        match inner.by_number.get(&number) {
            Some(e) => Ok(Found {
                number: number.to_string(),
                id: e.id.clone(),
                fingerprint: e.fingerprint.clone(),
            }),
            None => Err((404, "no such number".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_base::SecretKey;

    use data_encoding::BASE64;
    use ml_dsa::{MlDsa65, SigningKey};

    struct Computer(SecretKey, SigningKey<MlDsa65>);

    impl Computer {
        fn new() -> Self {
            let seed = SecretKey::generate().to_bytes();
            Self(
                SecretKey::generate(),
                SigningKey::<MlDsa65>::from_seed(&seed.into()),
            )
        }

        fn id(&self) -> String {
            HEXLOWER.encode(self.0.public().as_bytes())
        }

        fn mldsa_key(&self) -> Vec<u8> {
            self.1.as_ref().encode().to_vec()
        }

        fn fingerprint(&self) -> String {
            HEXLOWER.encode(&Sha256::digest(self.mldsa_key()))
        }

        /// A registration of `id` with this computer's keys.
        fn registration(&self, id: &str) -> serde_json::Value {
            let document = serde_json::json!({
                "type": "screenshare/register/2",
                "id": id,
                "fingerprint": self.fingerprint(),
                "time": now(),
            })
            .to_string();
            let context = crate::signed::CONTEXT;
            let message = [context, b"\n", document.as_bytes()].concat();
            let mldsa = self
                .1
                .expanded_key()
                .sign_deterministic(document.as_bytes(), context)
                .unwrap();
            serde_json::json!({
                "document": document,
                "id": id,
                "mldsa_key": BASE64.encode(&self.mldsa_key()),
                "ed25519": HEXLOWER.encode(&self.0.sign(&message).to_bytes()),
                "mldsa": BASE64.encode(&mldsa.encode()),
            })
        }
    }

    fn register(directory: &Directory, body: &serde_json::Value) -> Result<Found, (u16, String)> {
        directory.register(None, body.to_string().as_bytes())
    }

    fn claim(directory: &Directory, computer: &Computer) -> String {
        register(directory, &computer.registration(&computer.id()))
            .unwrap()
            .number
    }

    fn status(found: Result<Found, (u16, String)>) -> u16 {
        found.map_or_else(|(status, _)| status, |_| 200)
    }

    #[test]
    fn numbers_are_ten_digits_stable_and_survive_a_restart() {
        let file = std::env::temp_dir().join(format!("directory-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let computer = Computer::new();

        let directory = Directory::new(Some(file.clone()));
        let number = claim(&directory, &computer);
        assert_eq!(number.len(), 10, "{number}");
        assert_eq!(claim(&directory, &computer), number);

        let reloaded = Directory::new(Some(file.clone()));
        let found = reloaded.lookup(None, &number).unwrap();
        assert_eq!(found.id, computer.id());
        assert_eq!(found.fingerprint, computer.fingerprint());
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn nobody_can_claim_someone_elses_entry_without_both_keys() {
        let directory = Directory::new(None);
        let (victim, attacker) = (Computer::new(), Computer::new());
        // Neither signature is the victim's.
        let forged = attacker.registration(&victim.id());
        assert_eq!(status(register(&directory, &forged)), 403);
        assert_eq!(status(directory.lookup(None, "1234567890")), 404);

        // Only one of the two signatures.
        let honest = victim.registration(&victim.id());
        for stripped in ["ed25519", "mldsa"] {
            let mut body = honest.clone();
            body[stripped] = forged[stripped].clone();
            assert_eq!(status(register(&directory, &body)), 403, "{stripped}");
            body.as_object_mut().unwrap().remove(stripped);
            assert_eq!(status(register(&directory, &body)), 400, "{stripped}");
        }

        // The classical key broken: a valid Ed25519 signature for the victim's
        // id with another ML-DSA key does not move an entry.
        let number = claim(&directory, &victim);
        let broken = Computer(victim.0.clone(), attacker.1);
        let body = broken.registration(&victim.id());
        assert_eq!(status(register(&directory, &body)), 409);
        let found = directory.lookup(None, &number).unwrap();
        assert_eq!(found.fingerprint, victim.fingerprint());
    }

    #[test]
    fn lookups_are_rate_limited() {
        let directory = Directory::new(None);
        let limited = (0..200).any(|_| status(directory.lookup(None, "1234567890")) == 429);
        assert!(limited);
    }

    #[test]
    fn one_client_cannot_use_up_everyones_lookups() {
        let directory = Directory::new(None);
        let greedy = Some("203.0.113.7".parse().unwrap());
        let other = Some("198.51.100.9".parse().unwrap());
        let limited = (0..1000)
            .filter(|_| status(directory.lookup(greedy, "1234567890")) == 429)
            .count();
        assert!(limited >= 970, "{limited}");
        assert_eq!(status(directory.lookup(other, "1234567890")), 404);
        // Neighbouring IPv6 addresses count as one.
        let first = Some("2001:db8::1".parse().unwrap());
        while status(directory.lookup(first, "1234567890")) != 429 {}
        let next = Some("2001:db8::2".parse().unwrap());
        assert_eq!(status(directory.lookup(next, "1234567890")), 429);
    }

    #[test]
    fn a_damaged_line_loses_nothing_else_and_the_old_file_is_kept() {
        let folder = std::env::temp_dir().join(format!("directory-damage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("numbers.txt");
        let number = claim(&Directory::new(Some(file.clone())), &Computer::new());
        let mut damaged = std::fs::read(&file).unwrap();
        damaged.extend_from_slice(b"\xff\xfe torn");
        std::fs::write(&file, &damaged).unwrap();

        let reloaded = Directory::new(Some(file.clone()));
        assert_eq!(status(reloaded.lookup(None, &number)), 200);
        let kept: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().contains(".damaged-"))
            .collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(std::fs::read(&kept[0]).unwrap(), damaged);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
