//! Routes of the application API (API.md), and the bounds on request bodies.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, header};
use iroh_relay::server::{AppHandler, BytesBody, LongResponse};
use tokio::sync::Semaphore;

use crate::directory::{Directory, Found, PerClient, address_key, now};
use crate::identity::ServerKey;
use crate::presence::{self, Presence};
use crate::records::{self, Records};
use crate::signed;
use crate::signed::is_hex;
use crate::teams::{self, Teams};
use crate::updates::{Updates, is_name, text};

/// Request bodies held at once, in all.
const BODY_BUDGET: usize = 4 * 1024 * 1024;
/// Requests with a body in progress at once from one address.
const PER_ADDRESS: usize = 16;
const BODY_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Config {
    pub directory: PathBuf,
    pub data: PathBuf,
    pub updates: Option<PathBuf>,
    pub max_teams: usize,
    pub max_records: usize,
    pub key: ServerKey,
}

/// Bytes of a signed registration: a record, about 7.5 KiB.
const MAX_REGISTRATION: usize = records::MAX_BODY;

pub struct Api {
    key: ServerKey,
    directory: Directory,
    records: Records,
    teams: Teams,
    presence: Presence,
    updates: Option<Updates>,
    downloads: Mutex<PerClient>,
    budget: Semaphore,
    busy: Mutex<HashMap<u128, usize>>,
}

/// One request with a body from an address, counted until dropped.
struct Turn<'a>(&'a Api, Option<u128>);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let (Some(key), Ok(mut busy)) = (self.1, self.0.busy.lock())
            && let Some(n) = busy.get_mut(&key)
        {
            *n -= 1;
            if *n == 0 {
                busy.remove(&key);
            }
        }
    }
}

fn answer(
    status: u16,
    content_type: &str,
    body: impl Into<hyper::body::Bytes>,
) -> Response<BytesBody> {
    let mut response = Response::new(Box::new(text(body)) as BytesBody);
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap_or_default();
    if let Ok(value) = content_type.parse() {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    response
}

fn plain((status, body): (u16, String)) -> Response<BytesBody> {
    let json = status == 200 && body.starts_with('{');
    answer(
        status,
        if json {
            "application/json"
        } else {
            "text/plain"
        },
        body,
    )
}

fn header_of<'a>(request: &'a Request<Incoming>, name: &str) -> &'a str {
    request
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

/// The value the answer has to repeat.
fn nonce_of(request: &Request<Incoming>) -> Option<String> {
    let nonce = header_of(request, "x-nonce");
    is_hex::<16>(nonce).then(|| nonce.to_string())
}

/// What a signed request says about itself.
struct Claim {
    id: String,
    time: u64,
    signature: String,
}

impl Claim {
    fn of(request: &Request<Incoming>) -> Self {
        Self {
            id: header_of(request, "x-id").to_string(),
            time: header_of(request, "x-time").parse().unwrap_or(0),
            signature: header_of(request, "x-signature").to_string(),
        }
    }

    fn caller(
        &self,
        method: &str,
        path: &str,
        extra: &str,
        body: &[u8],
    ) -> Result<String, (u16, String)> {
        signed::caller(
            &self.id,
            self.time,
            &self.signature,
            method,
            path,
            extra,
            body,
        )
        .ok_or_else(|| {
            let reason = if !self.id.is_empty()
                && now().abs_diff(self.time) > crate::directory::CLOCK_SKEW
            {
                (400, "clock is wrong")
            } else {
                (403, "bad signature")
            };
            (reason.0, reason.1.to_string())
        })
    }
}

impl Api {
    pub fn new(config: Config) -> Arc<Self> {
        let directory = Directory::new(Some(config.directory));
        let records = Records::new(config.data.join("records"), config.max_records, &directory);
        let presence = Presence::new(config.key.pin());
        Arc::new(Self {
            key: config.key,
            directory,
            records,
            teams: Teams::new(config.data.join("teams"), config.max_teams),
            presence,
            updates: config.updates.map(Updates::new),
            downloads: Mutex::new(PerClient::with_burst(1.0, 12.0)),
            budget: Semaphore::new(BODY_BUDGET),
            busy: Mutex::new(HashMap::new()),
        })
    }

    pub fn handler(self: Arc<Self>) -> AppHandler {
        AppHandler(Arc::new(move |request, peer| {
            let api = self.clone();
            Box::pin(async move { api.route(request, peer.map(|a| a.ip())).await })
        }))
    }

    async fn route(
        self: Arc<Self>,
        request: Request<Incoming>,
        from: Option<IpAddr>,
    ) -> Response<BytesBody> {
        let path = request.uri().path().to_string();
        if let Some(name) = path.strip_prefix("/updates/") {
            return self.download(request.method(), name, from);
        }
        let get = request.method() == Method::GET;
        let post = request.method() == Method::POST;
        match path.as_str() {
            "/v1/lookup" if get => {
                let number = header_of(&request, "x-number").to_string();
                let Some(nonce) = nonce_of(&request) else {
                    return answer(400, "text/plain", "bad request");
                };
                self.blocking(move |api| {
                    let found = api.directory.lookup(from, &number);
                    api.signed_answer("screenshare/found/1", &nonce, found)
                })
                .await
            }
            "/v1/record" if get => {
                let number = header_of(&request, "x-number").to_string();
                self.blocking(move |api| api.records.fetch(&api.directory, from, &number))
                    .await
            }
            "/v1/team" if get => {
                let team = header_of(&request, "x-team").to_string();
                let claim = Claim::of(&request);
                self.blocking(
                    move |api| match claim.caller("GET", "/v1/team", &team, b"") {
                        Ok(caller) => api.teams.fetch(from, &team, &caller),
                        Err(refused) => refused,
                    },
                )
                .await
            }
            "/v1/register" | "/v1/record" | "/v1/team" | "/v1/presence" | "/v1/presence/query"
                if post =>
            {
                self.post(request, path, from).await
            }
            "/v1/register" | "/v1/lookup" | "/v1/record" | "/v1/team" | "/v1/presence"
            | "/v1/presence/query" => answer(405, "text/plain", "method not allowed"),
            _ => answer(404, "text/plain", "Not Found"),
        }
    }

    /// Signature checks and disk writes, off the threads that serve the relay.
    async fn blocking(
        self: Arc<Self>,
        work: impl FnOnce(&Api) -> (u16, String) + Send + 'static,
    ) -> Response<BytesBody> {
        let done = tokio::task::spawn_blocking(move || work(&self)).await;
        plain(done.unwrap_or_else(|_| (500, "unavailable".into())))
    }

    /// What was found, signed for the one asking. A refusal is not signed: it
    /// can only stop something, never point anywhere.
    fn signed_answer(
        &self,
        kind: &str,
        nonce: &str,
        found: Result<Found, (u16, String)>,
    ) -> (u16, String) {
        let found = match found {
            Ok(found) => found,
            Err(refused) => return refused,
        };
        let document = serde_json::json!({
            "type": kind,
            "nonce": nonce,
            "number": found.number,
            "id": found.id,
            "fingerprint": found.fingerprint,
        });
        self.sign(document)
    }

    fn sign(&self, document: serde_json::Value) -> (u16, String) {
        match self.key.sign(document.to_string()) {
            Some(envelope) => (200, envelope),
            None => (500, "unavailable".into()),
        }
    }

    fn turn(&self, from: Option<IpAddr>) -> Option<Turn<'_>> {
        let key = from.map(address_key);
        if let Some(key) = key {
            let mut busy = self.busy.lock().ok()?;
            let n = busy.entry(key).or_insert(0);
            if *n >= PER_ADDRESS {
                return None;
            }
            *n += 1;
        }
        Some(Turn(self, key))
    }

    async fn post(
        self: Arc<Self>,
        request: Request<Incoming>,
        path: String,
        from: Option<IpAddr>,
    ) -> Response<BytesBody> {
        let max = match path.as_str() {
            "/v1/register" => MAX_REGISTRATION,
            "/v1/record" => records::MAX_BODY,
            "/v1/team" => teams::MAX_BODY,
            _ => presence::MAX_BODY,
        };
        // The length is stated up front, so room is kept before reading.
        let Ok(length) = header_of(&request, "content-length").parse::<usize>() else {
            return answer(411, "text/plain", "length required");
        };
        if length > max {
            return answer(413, "text/plain", "too large");
        }
        let nonce = nonce_of(&request);
        // These are answered with a signature over what the client sent.
        if (path == "/v1/register" || path == "/v1/presence/query") && nonce.is_none() {
            return answer(400, "text/plain", "bad request");
        }
        let api = self.clone();
        let busy = || answer(503, "text/plain", "busy, try again");
        let Some(_turn) = api.turn(from) else {
            return busy();
        };
        let Ok(_room) = api.budget.try_acquire_many(length as u32) else {
            return busy();
        };
        let collected = Limited::new(request.into_body(), max).collect();
        let Ok(Ok(body)) = tokio::time::timeout(BODY_TIMEOUT, collected).await else {
            return answer(400, "text/plain", "bad request");
        };
        let body = body.to_bytes();
        self.clone()
            .blocking(move |api| match path.as_str() {
                "/v1/register" => {
                    let registered = api.directory.register(from, &body);
                    api.signed_answer(
                        "screenshare/registered/1",
                        &nonce.unwrap_or_default(),
                        registered,
                    )
                }
                "/v1/record" => api.records.publish(&api.directory, from, &body),
                "/v1/team" => api.teams.publish(from, &body),
                "/v1/presence" => api.presence.beat(from, &body, |id, fingerprint| {
                    api.directory.registered_with(id, fingerprint)
                }),
                _ => match api.presence.query(from, &body, &api.teams) {
                    Ok(online) => api.sign(serde_json::json!({
                        "type": "screenshare/online/1",
                        "nonce": nonce.unwrap_or_default(),
                        "online": online,
                    })),
                    Err(refused) => refused,
                },
            })
            .await
    }

    fn download(&self, method: &Method, name: &str, from: Option<IpAddr>) -> Response<BytesBody> {
        if method != Method::GET && method != Method::HEAD {
            return answer(405, "text/plain", "method not allowed");
        }
        let Some(updates) = self.updates.as_ref().filter(|_| is_name(name)) else {
            return answer(404, "text/plain", "no such file");
        };
        if !self.downloads.lock().is_ok_and(|mut d| d.take(from)) {
            return answer(429, "text/plain", "busy, try again");
        }
        let body = match updates.open(name, from) {
            Ok(body) => body,
            Err((status, reason)) => return answer(status, "text/plain", reason),
        };
        let mut response = Response::new(Box::new(body) as BytesBody);
        let headers = response.headers_mut();
        let kind = if name.ends_with(".json") {
            "application/json"
        } else {
            "application/octet-stream"
        };
        headers.insert(header::CONTENT_TYPE, header::HeaderValue::from_static(kind));
        headers.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-cache"),
        );
        // A slow download may run long; the connection ends with it.
        headers.insert(
            header::CONNECTION,
            header::HeaderValue::from_static("close"),
        );
        response.extensions_mut().insert(LongResponse);
        response
    }
}
