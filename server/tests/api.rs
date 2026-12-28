//! The API as a client sees it: the real program, over HTTP. The signing here
//! is written from API.md, not shared with the server.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{BASE32_NOPAD, BASE64, HEXLOWER};
use iroh_base::SecretKey;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const CONTEXT: &[u8] = b"screenshare/signed/1";
const SERVER_CONTEXT: &[u8] = b"screenshare/server/1";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Computer {
    key: SecretKey,
    mldsa: SigningKey<MlDsa65>,
}

impl Computer {
    fn new(seed: u8) -> Self {
        Self {
            key: SecretKey::generate(),
            mldsa: SigningKey::<MlDsa65>::from_seed(&[seed; 32].into()),
        }
    }

    fn id(&self) -> String {
        HEXLOWER.encode(self.key.public().as_bytes())
    }

    fn mldsa_public(&self) -> Vec<u8> {
        self.mldsa.as_ref().encode().to_vec()
    }

    fn fingerprint(&self) -> String {
        HEXLOWER.encode(&Sha256::digest(self.mldsa_public()))
    }

    fn team(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"screenshare/team-id/1");
        hash.update(self.key.public().as_bytes());
        hash.update(self.mldsa_public());
        HEXLOWER.encode(&hash.finalize())
    }

    fn envelope(&self, document: &Value) -> Value {
        let document = document.to_string();
        let message = [CONTEXT, b"\n", document.as_bytes()].concat();
        let signature = self
            .mldsa
            .expanded_key()
            .sign_deterministic(document.as_bytes(), CONTEXT)
            .unwrap();
        json!({
            "document": document,
            "id": self.id(),
            "mldsa_key": BASE64.encode(&self.mldsa_public()),
            "ed25519": HEXLOWER.encode(&self.key.sign(&message).to_bytes()),
            "mldsa": BASE64.encode(&signature.encode()),
        })
    }

    fn registration(&self, time: u64) -> Value {
        self.envelope(&json!({
            "type": "screenshare/register/2",
            "id": self.id(),
            "fingerprint": self.fingerprint(),
            "time": time,
        }))
    }

    fn record(&self, time: u64) -> Value {
        self.envelope(&json!({
            "type": "screenshare/record/1",
            "id": self.id(),
            "fingerprint": self.fingerprint(),
            "time": time,
        }))
    }

    fn team_document(&self, version: u64, members: &[&Computer], data: &str) -> Value {
        let members: Vec<Value> = members
            .iter()
            .map(|m| json!({"id": m.id(), "fingerprint": m.fingerprint()}))
            .collect();
        self.envelope(&json!({
            "type": "screenshare/team/1",
            "team": self.team(),
            "version": version,
            "time": now(),
            "members": members,
            "data": data,
        }))
    }

    fn signed_headers(
        &self,
        method: &str,
        path: &str,
        time: u64,
        extra: &str,
        body: &str,
    ) -> Vec<(&'static str, String)> {
        let message = format!(
            "screenshare/request/1\n{method}\n{path}\n{time}\n{extra}\n{}",
            HEXLOWER.encode(&Sha256::digest(body.as_bytes()))
        );
        vec![
            ("x-id", self.id()),
            ("x-time", time.to_string()),
            (
                "x-signature",
                HEXLOWER.encode(&self.key.sign(message.as_bytes()).to_bytes()),
            ),
        ]
    }
}

/// What the client does with a record (API.md, "Checking a record").
fn check(record: &str, fingerprint: &str, id: &str) -> bool {
    let Ok(e) = serde_json::from_str::<Value>(record) else {
        return false;
    };
    let field = |name: &str| e[name].as_str().unwrap_or_default().to_string();
    let document = field("document");
    let Ok(d) = serde_json::from_str::<Value>(&document) else {
        return false;
    };
    let key = BASE64
        .decode(field("mldsa_key").as_bytes())
        .unwrap_or_default();
    let signature = BASE64.decode(field("mldsa").as_bytes()).unwrap_or_default();
    let (Ok(encoded_key), Ok(encoded)) = (
        EncodedVerifyingKey::<MlDsa65>::try_from(key.as_slice()),
        EncodedSignature::<MlDsa65>::try_from(signature.as_slice()),
    ) else {
        return false;
    };
    let Some(signature) = ml_dsa::Signature::<MlDsa65>::decode(&encoded) else {
        return false;
    };
    let ed: [u8; 64] = HEXLOWER
        .decode(field("ed25519").as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .unwrap_or([0; 64]);
    let raw: [u8; 32] = HEXLOWER.decode(id.as_bytes()).unwrap().try_into().unwrap();
    let message = [CONTEXT, b"\n", document.as_bytes()].concat();
    d["type"] == "screenshare/record/1"
        && d["id"] == id
        && field("id") == id
        && d["fingerprint"] == fingerprint
        && HEXLOWER.encode(&Sha256::digest(&key)) == fingerprint
        && iroh_base::EndpointId::from_bytes(&raw)
            .unwrap()
            .verify(&message, &iroh_base::Signature::from_bytes(&ed))
            .is_ok()
        && VerifyingKey::<MlDsa65>::decode(&encoded_key).verify_with_context(
            document.as_bytes(),
            CONTEXT,
            &signature,
        )
}

struct Server {
    child: Child,
    port: u16,
    /// What it printed as the key to pin.
    key: String,
    folder: PathBuf,
}

impl Server {
    fn start() -> Self {
        let folder = std::env::temp_dir().join(format!(
            "relay-api-{}",
            SecretKey::generate().public().fmt_short()
        ));
        std::fs::create_dir_all(folder.join("updates")).unwrap();
        let (child, port, key) = Self::run(&folder);
        Self {
            child,
            port,
            key,
            folder,
        }
    }

    fn run(folder: &std::path::Path) -> (Child, u16, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_relay-server"))
            .args(["--dev", "--http-port", "0", "--directory"])
            .arg(folder.join("numbers.txt"))
            .arg("--updates")
            .arg(folder.join("updates"))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let (mut key, mut line) = (String::new(), String::new());
        out.read_line(&mut key).unwrap();
        out.read_line(&mut line).unwrap();
        let key = key
            .trim()
            .strip_prefix("server key ")
            .expect("its key")
            .to_string();
        let port = line
            .split("127.0.0.1:")
            .nth(1)
            .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("unexpected server output: {line}"));
        (child, port, key)
    }

    fn restart(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let key;
        (self.child, self.port, key) = Self::run(&self.folder);
        assert_eq!(key, self.key, "the same keys after a restart");
    }

    fn raw(&self, head: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream.write_all(head.as_bytes()).unwrap();
        // The server may answer and close without reading an oversized body.
        let _ = stream.write_all(body);
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        let end = answer
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("an answer");
        let status = std::str::from_utf8(&answer[9..12])
            .unwrap()
            .parse()
            .unwrap();
        (status, answer[end + 4..].to_vec())
    }

    fn request_bytes(&self, path: &str) -> (u16, Vec<u8>) {
        self.raw(
            &format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n"),
            b"",
        )
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: &str,
    ) -> (u16, String) {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: {}\r\n",
            body.len()
        );
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let (status, body) = self.raw(&head, body.as_bytes());
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    fn post(&self, path: &str, body: &Value) -> (u16, String) {
        self.request("POST", path, &[], &body.to_string())
    }

    fn signed(
        &self,
        who: &Computer,
        method: &str,
        path: &str,
        extra: &str,
        body: &str,
    ) -> (u16, String) {
        let mut headers = who.signed_headers(method, path, now(), extra, body);
        if !extra.is_empty() {
            headers.push(("x-team", extra.to_string()));
        }
        self.request(method, path, &headers, body)
    }
}

/// What the app does with a signed answer: the pinned keys, both signatures,
/// and the value it sent coming back.
fn answered(body: &str, pin: &str, kind: &str, nonce: &str) -> Option<Value> {
    let e: Value = serde_json::from_str(body).ok()?;
    let field = |name: &str| e[name].as_str().unwrap_or_default().to_string();
    let document = field("document");
    let ed: [u8; 32] = HEXLOWER
        .decode(field("id").as_bytes())
        .ok()?
        .try_into()
        .ok()?;
    let key = BASE64.decode(field("mldsa_key").as_bytes()).ok()?;
    let mut hash = Sha256::new();
    hash.update(b"screenshare/server-key/1");
    hash.update(ed);
    hash.update(&key);
    let signature: [u8; 64] = HEXLOWER
        .decode(field("ed25519").as_bytes())
        .ok()?
        .try_into()
        .ok()?;
    let message = [SERVER_CONTEXT, b"\n", document.as_bytes()].concat();
    iroh_base::EndpointId::from_bytes(&ed)
        .ok()?
        .verify(&message, &iroh_base::Signature::from_bytes(&signature))
        .ok()?;
    let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(key.as_slice()).ok()?;
    let mldsa = BASE64.decode(field("mldsa").as_bytes()).ok()?;
    let encoded = EncodedSignature::<MlDsa65>::try_from(mldsa.as_slice()).ok()?;
    let good = VerifyingKey::<MlDsa65>::decode(&encoded_key).verify_with_context(
        document.as_bytes(),
        SERVER_CONTEXT,
        &ml_dsa::Signature::<MlDsa65>::decode(&encoded)?,
    );
    let document: Value = serde_json::from_str(&document).ok()?;
    let ours = HEXLOWER.encode(&hash.finalize()) == pin
        && good
        && document["type"] == kind
        && document["nonce"] == nonce;
    ours.then_some(document)
}

const NONCE: &str = "000102030405060708090a0b0c0d0e0f";

impl Server {
    fn lookup(&self, number: &str) -> (u16, String) {
        let asked = [("x-number", number.to_string()), ("x-nonce", NONCE.into())];
        self.request("GET", "/v1/lookup", &asked, "")
    }

    fn register(&self, body: &Value) -> (u16, String) {
        let asked = [("x-nonce", NONCE.to_string())];
        self.request("POST", "/v1/register", &asked, &body.to_string())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

#[test]
fn a_record_can_be_checked_and_survives_a_restart() {
    let mut server = Server::start();
    let computer = Computer::new(1);
    let (status, number) = server.post("/v1/record", &computer.record(now()));
    assert_eq!((status, number.len()), (200, 10), "{number}");

    let asked = [("x-number", number.clone())];
    let (status, found) = server.lookup(&number);
    assert_eq!(status, 200, "{found}");
    let found = answered(&found, &server.key, "screenshare/found/1", NONCE).expect("signed");
    assert_eq!(found["id"], computer.id());
    assert_eq!(found["fingerprint"], computer.fingerprint());
    server.restart();
    let (status, record) = server.request("GET", "/v1/record", &asked, "");
    assert_eq!(status, 200, "{record}");
    assert!(check(&record, &computer.fingerprint(), &computer.id()));
    // Not for another identity, and not once altered.
    let other = Computer::new(2);
    assert!(!check(&record, &other.fingerprint(), &other.id()));
    assert!(!check(
        &record.replace("\\\"time\\\":", "\\\"time\\\":1"),
        &computer.fingerprint(),
        &computer.id()
    ));
}

#[test]
fn records_that_are_not_the_owners_are_refused() {
    let server = Server::start();
    let (victim, attacker) = (Computer::new(1), Computer::new(2));
    let (_, number) = server.post("/v1/record", &victim.record(now()));

    // The attacker's signatures over the victim's document.
    let mut forged = attacker.envelope(&json!({
        "type": "screenshare/record/1", "id": victim.id(),
        "fingerprint": attacker.fingerprint(), "time": now(),
    }));
    assert_eq!(server.post("/v1/record", &forged).0, 400);
    forged["id"] = victim.id().into();
    assert_eq!(server.post("/v1/record", &forged).0, 403);

    // One good signature is not enough.
    let mut half = victim.record(now());
    half["mldsa"] = attacker.record(now())["mldsa"].clone();
    assert_eq!(server.post("/v1/record", &half).0, 403);

    // A fingerprint that is not of the key that signed.
    let wrong = victim.envelope(&json!({
        "type": "screenshare/record/1", "id": victim.id(),
        "fingerprint": "00".repeat(32), "time": now(),
    }));
    assert_eq!(server.post("/v1/record", &wrong).0, 403);
    assert_eq!(
        server.post("/v1/record", &victim.record(now() - 4000)).0,
        400
    );
    assert_eq!(
        server.post("/v1/record", &victim.record(now() - 300)).0,
        409
    );

    let (status, record) = server.request("GET", "/v1/record", &[("x-number", number)], "");
    assert_eq!(status, 200);
    assert!(check(&record, &victim.fingerprint(), &victim.id()));
}

#[test]
fn a_team_is_its_admins_and_is_read_only_by_its_members() {
    let mut server = Server::start();
    let (admin, member, stranger) = (Computer::new(1), Computer::new(2), Computer::new(3));
    let team = admin.team();
    assert_eq!(
        server.post("/v1/team", &admin.team_document(1, &[&member], "c2VjcmV0")),
        (200, "1".into())
    );

    // Someone else cannot write it, even with a higher version.
    let mut theirs = json!({
        "type": "screenshare/team/1", "team": team, "version": 2, "time": now(),
        "members": [], "data": "",
    });
    assert_eq!(server.post("/v1/team", &stranger.envelope(&theirs)).0, 403);
    // Nor move it to their own keys by naming the admin's id.
    theirs["version"] = 2.into();
    let mut forged = stranger.envelope(&theirs);
    forged["id"] = admin.id().into();
    assert_eq!(server.post("/v1/team", &forged).0, 403);

    server.restart();
    for who in [&admin, &member] {
        let (status, body) = server.signed(who, "GET", "/v1/team", &team, "");
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("c2VjcmV0"));
    }
    let refused = server.signed(&stranger, "GET", "/v1/team", &team, "");
    assert_eq!(
        refused,
        server.signed(&stranger, "GET", "/v1/team", &"0".repeat(64), "")
    );
    assert_eq!(refused.0, 404);
    // A signature for one team does not open another, and an old one nothing.
    let mut headers = member.signed_headers("GET", "/v1/team", now(), &"0".repeat(64), "");
    headers.push(("x-team", team.clone()));
    assert_eq!(server.request("GET", "/v1/team", &headers, "").0, 403);
    let mut headers = member.signed_headers("GET", "/v1/team", now() - 4000, &team, "");
    headers.push(("x-team", team.clone()));
    assert_eq!(server.request("GET", "/v1/team", &headers, "").0, 400);

    // Versions go up by one: no replay, no skipping.
    let second = admin.team_document(2, &[], "");
    assert_eq!(server.post("/v1/team", &second), (200, "2".into()));
    assert_eq!(server.post("/v1/team", &second), (409, "version 2".into()));
    assert_eq!(
        server
            .post("/v1/team", &admin.team_document(1, &[&member], ""))
            .0,
        409
    );
    assert_eq!(
        server.post("/v1/team", &admin.team_document(4, &[], "")).0,
        409
    );
    // Removed, so no longer let in.
    assert_eq!(server.signed(&member, "GET", "/v1/team", &team, "").0, 404);
}

#[test]
fn oversized_and_malformed_requests_are_refused() {
    let server = Server::start();
    let admin = Computer::new(1);
    let big = "A".repeat(90_000);
    assert_eq!(
        server
            .post("/v1/team", &admin.team_document(1, &[], &big))
            .0,
        413
    );
    assert_eq!(
        server
            .request("POST", "/v1/team", &[], &"x".repeat(140_000))
            .0,
        413
    );
    assert_eq!(
        server
            .request("POST", "/v1/record", &[], &"x".repeat(13_000))
            .0,
        413
    );
    assert_eq!(server.request("POST", "/v1/presence", &[], "{}").0, 400);
    assert_eq!(server.request("POST", "/v1/record", &[], "not json").0, 400);
    let (status, _) = server.raw(
        "POST /v1/record HTTP/1.1\r\nhost: x\r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n",
        b"0\r\n\r\n",
    );
    assert_eq!(status, 411);
    assert_eq!(server.request("DELETE", "/v1/team", &[], "").0, 405);
    assert_eq!(server.request("GET", "/v1/nothing", &[], "").0, 404);
}

impl Computer {
    /// What this computer is known by for presence: both of its keys.
    fn tag(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"screenshare/presence-tag/1");
        hash.update(self.key.public().as_bytes());
        hash.update(Sha256::digest(self.mldsa_public()));
        HEXLOWER.encode(&hash.finalize())
    }

    fn beat(&self, server: &Server, time: u64, watchers: &[String], teams: &[String]) -> Value {
        self.envelope(&json!({
            "type": "screenshare/presence/2",
            "id": self.id(),
            "server": server.key,
            "time": time,
            "watchers": watchers,
            "teams": teams,
        }))
    }

    fn question(&self, server: &Server, computers: &[String]) -> Value {
        self.envelope(&json!({
            "type": "screenshare/presence-query/2",
            "id": self.id(),
            "server": server.key,
            "time": now(),
            "computers": computers,
        }))
    }
}

impl Server {
    fn ask(&self, body: &Value) -> (u16, String) {
        let asked = [("x-nonce", NONCE.to_string())];
        self.request("POST", "/v1/presence/query", &asked, &body.to_string())
    }

    /// Which of `computers` `who` is told are online, checked as the app does.
    fn online(&self, who: &Computer, computers: &[String]) -> Value {
        let (status, body) = self.ask(&who.question(self, computers));
        assert_eq!(status, 200, "{body}");
        answered(&body, &self.key, "screenshare/online/1", NONCE).expect("signed")["online"].clone()
    }
}

#[test]
fn presence_is_told_only_to_those_each_computer_chose() {
    let server = Server::start();
    let (admin, member, friend, stranger) = (
        Computer::new(1),
        Computer::new(2),
        Computer::new(3),
        Computer::new(4),
    );
    for c in [&admin, &member, &friend, &stranger] {
        assert_eq!(server.register(&c.registration(now())).0, 200);
    }
    server.post("/v1/team", &admin.team_document(1, &[&member], ""));

    let announce = |time, watchers: &[String], teams: &[String]| {
        server
            .post("/v1/presence", &member.beat(&server, time, watchers, teams))
            .0
    };
    let time = now();
    assert_eq!(announce(time, &[friend.tag()], &[admin.team()]), 200);
    let asked = [member.tag()];
    assert_eq!(server.online(&admin, &asked), json!([member.tag()]));
    assert_eq!(server.online(&friend, &asked), json!([member.tag()]));
    assert_eq!(server.online(&stranger, &asked), json!([]));

    // The Ed25519 key of an allowed computer with another ML-DSA key, as after
    // that one is broken, is a stranger.
    let forged = Computer {
        key: friend.key.clone(),
        mldsa: Computer::new(8).mldsa,
    };
    assert_eq!(server.online(&forged, &asked), json!([]));
    // And cannot say who may see the computer it imitates.
    let imitation = Computer {
        key: member.key.clone(),
        mldsa: Computer::new(8).mldsa,
    };
    let claim = imitation.beat(&server, time + 1, &[stranger.tag()], &[]);
    assert_eq!(server.post("/v1/presence", &claim).0, 403);
    assert_eq!(server.online(&stranger, &asked), json!([]));

    // One signature of the two is not enough, either way.
    for part in ["ed25519", "mldsa"] {
        let mut body = member.beat(&server, time + 1, &[stranger.tag()], &[]);
        body[part] = stranger.beat(&server, time + 1, &[stranger.tag()], &[])[part].clone();
        assert_eq!(server.post("/v1/presence", &body).0, 403, "{part}");
        let mut body = friend.question(&server, &asked);
        body[part] = stranger.question(&server, &asked)[part].clone();
        assert_eq!(server.ask(&body).0, 403, "{part}");
    }

    // A stranger naming the team tells them nothing about the member.
    let claim = stranger.beat(&server, now(), &[], &[admin.team()]);
    assert_eq!(server.post("/v1/presence", &claim).0, 200);
    assert_eq!(server.online(&stranger, &asked), json!([]));

    // Older than the last, meant for another server, or unsigned: refused.
    assert_eq!(announce(time - 1, &[friend.tag()], &[]), 409);
    assert_eq!(announce(time - 3600, &[friend.tag()], &[]), 400);
    let other = Server::start();
    let elsewhere = member.beat(&other, time + 1, &[friend.tag()], &[]);
    assert_eq!(server.post("/v1/presence", &elsewhere).0, 400);

    // Listing nobody goes offline; an unregistered computer cannot announce.
    assert_eq!(announce(time + 2, &[], &[]), 200);
    assert_eq!(server.online(&admin, &asked), json!([]));
    let unknown = Computer::new(9);
    assert_eq!(
        server
            .post(
                "/v1/presence",
                &unknown.beat(&server, now(), &[friend.tag()], &[])
            )
            .0,
        403
    );
}

#[test]
fn update_files_are_served_and_nothing_else_is() {
    let server = Server::start();
    let updates = server.folder.join("updates");
    let bytes: Vec<u8> = (0..5_000_000u32).map(|i| (i * 7) as u8).collect();
    std::fs::write(updates.join("app-1.2.bin"), &bytes).unwrap();
    std::fs::write(updates.join("latest.json"), r#"{"version":"1.2"}"#).unwrap();
    std::fs::write(updates.join(".secret"), "no").unwrap();
    std::fs::write(server.folder.join("outside"), "no").unwrap();
    std::fs::create_dir(updates.join("sub")).unwrap();

    let get = |path: &str| server.request_bytes(path);
    assert_eq!(get("/updates/app-1.2.bin"), (200, bytes));
    assert_eq!(get("/updates/latest.json").1, br#"{"version":"1.2"}"#);
    for path in [
        "/updates/.secret",
        "/updates/../outside",
        "/updates/%2e%2e/outside",
        "/updates/sub",
        "/updates/",
        "/updates/none",
    ] {
        assert_eq!(get(path).0, 404, "{path}");
    }
    assert_eq!(
        server.request("POST", "/updates/latest.json", &[], "").0,
        405
    );
    let (status, body) = server.request("HEAD", "/updates/app-1.2.bin", &[], "");
    assert_eq!((status, body.as_str()), (200, ""));
}

/// The test vectors in API.md.
#[test]
fn documented_test_vectors() {
    let key = SecretKey::from_bytes(&[7; 32]);
    let mldsa = SigningKey::<MlDsa65>::from_seed(&[7; 32].into());
    let computer = Computer { key, mldsa };
    let mut hash = Sha256::new();
    hash.update(b"screenshare/computer-code/1");
    hash.update(computer.key.public().as_bytes());
    hash.update(HEXLOWER.decode(computer.fingerprint().as_bytes()).unwrap());
    let code = BASE32_NOPAD.encode(&hash.finalize()).to_ascii_lowercase()[..20].to_string();
    println!(
        "id {}\nfingerprint {}\ncomputer code {code}\nteam {}",
        computer.id(),
        computer.fingerprint(),
        computer.team()
    );
}

#[test]
fn registrations_need_both_keys_and_answers_are_signed_by_the_server() {
    let server = Server::start();
    let computer = Computer::new(1);
    let (status, body) = server.register(&computer.registration(now()));
    assert_eq!(status, 200, "{body}");
    let given = answered(&body, &server.key, "screenshare/registered/1", NONCE).expect("signed");
    let number = given["number"].as_str().unwrap().to_string();
    assert_eq!(number.len(), 10);
    assert_eq!(given["id"], computer.id());

    let (_, found) = server.lookup(&number);
    let kind = "screenshare/found/1";
    assert!(answered(&found, &server.key, kind, NONCE).is_some());
    // Not another server's, not an earlier answer, not once altered.
    let other = Server::start();
    assert_ne!(other.key, server.key);
    assert!(answered(&found, &other.key, kind, NONCE).is_none());
    assert!(answered(&found, &server.key, kind, &"ff".repeat(16)).is_none());
    assert!(
        answered(
            &found.replace(&number, "1000000000"),
            &server.key,
            kind,
            NONCE
        )
        .is_none()
    );

    // Nothing without the value to repeat, or signed by one key alone.
    assert_eq!(
        server
            .request("GET", "/v1/lookup", &[("x-number", number.clone())], "")
            .0,
        400
    );
    assert_eq!(
        server.post("/v1/register", &computer.registration(now())).0,
        400
    );
    let mut half = computer.registration(now());
    half["mldsa"] = Computer::new(2).registration(now())["mldsa"].clone();
    assert_eq!(server.register(&half).0, 403);
    assert_eq!(server.register(&computer.registration(now() - 4000)).0, 400);
    // The old classical-only registration is gone.
    assert_eq!(server.request("GET", "/v1/register", &[], "").0, 405);

    // The first ML-DSA key stays: a broken Ed25519 key alone moves nothing.
    let broken = Computer {
        key: computer.key.clone(),
        mldsa: Computer::new(2).mldsa,
    };
    assert_eq!(server.register(&broken.registration(now())).0, 409);
    assert_eq!(server.post("/v1/record", &broken.record(now())).0, 409);

    // No record until one is published; publishing keeps the number.
    let asked = [("x-number", number.clone())];
    assert_eq!(server.request("GET", "/v1/record", &asked, "").0, 404);
    assert_eq!(
        server.post("/v1/record", &computer.record(now())),
        (200, number)
    );
}
