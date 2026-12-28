# Server API

This is what the app and the server say to each other, written so that you could
build your own client. Everything is on the relay's own port and TLS (X25519MLKEM768 only). Plain HTTP
exists only with `--dev`.

A client that offers `mldsa65` signatures is given a self-signed ML-DSA-65
certificate whose key is the server's (see Keys). Its DNS name is
`<first 32 hex>.<last 32 hex>.ed25519.invalid`, the server's Ed25519 public key.
The app offers only `mldsa65`, works out the server key from that certificate,
and accepts it only if it is the pinned one; names and dates are not checked.

## General rules

- Text answers unless the body starts with `{` (then `application/json`).
- Hex is **lower case**. Base64 is standard with padding. Times are Unix seconds
  and must be within 600 s of the server's clock.
- `POST` needs `content-length` (no chunked bodies): else `411`.
- A connection is closed 30 s after it opens (15 minutes for a download). Do not
  rely on keep-alive; retry on a closed connection.
- JSON with unknown fields is refused.

| Status | Meaning |
|---|---|
| 200 | Done |
| 400 | `bad request`, `clock is wrong` or `too many` |
| 403 | `bad signature`, `register first`, `not this team's admin`, `fingerprint is not of this key` |
| 404 | Not there, or not yours to see |
| 405 / 411 / 413 | Wrong method / no length / too large |
| 409 | Version or time conflict, or another identity key |
| 429 / 503 | Rate limit, or no room: wait and retry |

## Keys

Each computer already has both:

- **id**: its Ed25519 public key (iroh `EndpointId`), 32 bytes.
- **ML-DSA-65 key**: 1952 bytes. **fingerprint** = the whole
  `SHA-256(mldsa_public_key)`, 32 bytes.

The server has one of each too, kept in `--key-file`. Its **server key** is
`SHA-256("screenshare/server-key/1" || Ed25519 public key || ML-DSA-65 public key)`,
which apps pin.

## Signed envelope

Records and teams are uploaded and downloaded as:

```json
{
  "document": "<a JSON object, as a string>",
  "id": "<signer's id, 64 hex>",
  "mldsa_key": "<base64, 1952 bytes>",
  "ed25519": "<128 hex>",
  "mldsa": "<base64, 3309 bytes>"
}
```

- `ed25519` signs the bytes `"screenshare/signed/1\n" + document`.
- `mldsa` is ML-DSA-65 over the bytes of `document` with context string
  `screenshare/signed/1`.

The signed bytes are the string exactly as sent, so no canonical JSON is needed.
**A verifier must check both signatures**, then parse that same string.

## Signed requests

Headers `x-id`, `x-time`, `x-signature` (Ed25519, 128 hex) over the text below.
They authorise team reads only, which the app does not use; they are **not
post-quantum**.

```
screenshare/request/1\n<METHOD>\n<path>\n<x-time>\n<extra>\n<hex SHA-256 of body>
```

`extra` is the team id for `GET /v1/team` and empty otherwise. An empty body
hashes as the empty string. No trailing newline.

## Numbers

Registrations are signed by the computer with both of its keys, and answers by
the server with both of its. Both requests carry `x-nonce`, 32 hex digits chosen
by the client, which the answer repeats.

### `POST /v1/register`

Body: a signed envelope (at most 12 KiB) whose `document` is

```json
{"type":"screenshare/register/2","id":"<64 hex>","fingerprint":"<64 hex>","time":1766600000}
```

`id` must be the envelope's `id`; `fingerprint` must be that of `mldsa_key`.
The first fingerprint registered for an id stays with it: another is `409`, so a
forged Ed25519 signature alone cannot move an entry.

### `GET /v1/lookup`

Header `x-number`.

### The signed answer

A successful answer to either is an envelope with the server's `id` (Ed25519),
`mldsa_key` and two signatures, over the context `screenshare/server/1` instead
of `screenshare/signed/1`. Its `document` is

```json
{"type":"screenshare/registered/1","nonce":"<as sent>","number":"<10 digits>","id":"<64 hex>","fingerprint":"<64 hex>"}
```

with type `screenshare/found/1` for a lookup. **The client must** check that the
two public keys hash to the pinned server key, that both signatures verify, and
that type, nonce, and number (or its own id and fingerprint) are what it asked
about. Refusals are not signed: they can stop a connection, never redirect one.

The other answers below are **not** signed by the server, except presence.

### `POST /v1/record`: register and publish a signed record

Body: an envelope (at most 12 KiB) whose `document` is

```json
{"type":"screenshare/record/1","id":"<64 hex>","fingerprint":"<64 hex>","time":1766600000}
```

`id` must be the envelope's `id`; `fingerprint` must be that of `mldsa_key`.
Answer: the number (the same one `/v1/register` gives). The app does not use
records yet. `409` means the stored record is newer, or another identity key is
registered for this id.

### `GET /v1/record`

Header `x-number`. Answer: the envelope. It counts against the same limits as
`lookup`. `404 no record` means the computer has not published one.

## Checking a record

A record is checked by its two envelope signatures, `type`, `document.id ==
envelope.id`, and `SHA-256(mldsa_key) == document.fingerprint`. That stops an
altered record, but does not tie it to a number: a dishonest server can make its
own keys and sign a valid record for them. What does tie them, at first contact,
travels outside the server: the full address, or the **computer code**

```
first 20 characters of lower-case base32 (RFC 4648, no padding) of
SHA-256("screenshare/computer-code/1" || id (32 bytes) || fingerprint (32 bytes))
```

shown as `xxxx-xxxx-xxxx-xxxx-xxxx`, ignoring case, spaces and hyphens. Without
either, the app has a person at each end confirm a six-digit code.

## Teams

No accounts. A team is its admin's two keys:

```
team id = hex SHA-256("screenshare/team-id/1" || admin id (32 bytes) || admin mldsa_public_key)
```

### `POST /v1/team`: create or replace (admin)

Body: an envelope signed by the admin, at most 128 KiB, `document`:

```json
{"type":"screenshare/team/1","team":"<team id>","version":1,"time":1766600000,
 "members":[{"id":"<64 hex>","fingerprint":"<64 hex>"}],
 "data":"<opaque string>"}
```

- At most 100 members, no id twice; `data` at most 87,384 characters (64 KiB as
  base64).
- A new team may start at any `version` ≥ 1. After that each upload must be
  exactly the stored version + 1; else `409` with the body `version N`.
- Answer: the version.
- To add or remove a member, upload a new version. A lost admin key means a new
  team.

### `GET /v1/team`: read (admin and members)

Headers `x-team`, plus signed request headers with `extra` = the team id. Answer:
the envelope. Anyone else gets `404`, the same as for a team that does not exist.

### The client must

1. Get the team id from the admin, outside the server.
2. Check both signatures, `team id == hash of the envelope's id and mldsa_key`,
   and `document.team == team id`.
3. Remember the highest version accepted and refuse a lower one.

A server can still **withhold** a newer version (so a removal seems not to have
happened), and after a fresh install there is no remembered version.

### `data`

The server never reads it; encrypt it. Recommended: a random 32-byte team key
given to members with the team id in the invite; `data` =
`base64(12-byte nonce || AES-256-GCM(plaintext))` with `team id || version` as
associated data. The plaintext is the app's own format, for example
`{"customers":[{"name":"","computers":[{"number":"","id":"","fingerprint":"","label":""}]}]}`.
Only the admin can write it. A removed member can no longer fetch, but still has
the old key: change the key on removal and give it to those who remain.

The server does see team ids, member ids and fingerprints, sizes and timing.

## Presence

A computer says who may know it is online. Nothing is stored on disk.

A computer is named by its **tag**, so that neither of its keys alone passes
for it:

```
tag = hex SHA-256("screenshare/presence-tag/1" || id (32 bytes) || fingerprint (32 bytes))
```

Both requests are envelopes signed with both of the sender's keys, at most
16 KiB, and their `document` names the server's key, so that no other server can
be handed them.

### `POST /v1/presence` (registered computers only)

```json
{"type":"screenshare/presence/2","id":"<64 hex>","server":"<server key>",
 "time":1766600000,"watchers":["<tag>"],"teams":["<team id>"]}
```

The id and ML-DSA key must be those its number was registered with. At most 100
watchers and 8 teams. Send **every 60 s**; after 150 s without one the computer
is offline. Both lists empty goes offline now. `409` if `time` is before the last
one. Answer `ok`.

### `POST /v1/presence/query` (any computer or phone)

Header `x-nonce`, as for numbers.

```json
{"type":"screenshare/presence-query/2","id":"<64 hex>","server":"<server key>",
 "time":1766600000,"computers":["<tag>"]}
```

At most 100 tags. The answer is signed by the server, like a lookup:

```json
{"type":"screenshare/online/1","nonce":"<as sent>","online":["<tag>"]}
```

It repeats only the tags that are online **and** whose owner listed the caller's
tag, or a team the caller belongs to (by id and ML-DSA key). Offline, unknown and
not allowed look the same. The app must check the answer as it checks a lookup.

Someone who has broken TLS could repeat a heartbeat for up to 10 minutes after
the computer goes offline. The server sees which tags each computer lists, and
who asks about whom.

## Updates

`GET` or `HEAD /updates/<name>` serves a file from `--updates`. Names: 1 to 128 of
`A-Z a-z 0-9 . _ -`, not starting with a dot; no subfolders. No resume (`Range`
is ignored). `404` if missing or `--updates` is not set.

The server neither signs nor checks, and **no signing key belongs on it**. So the
app must: pin the release public keys; verify the manifest (suggested:
`latest.json` as an envelope as above, listing each file's name, size and
SHA-256); verify each download against it; and refuse a version that is not newer.
To publish, add new files under new names, then rename the new manifest over the
old one. Do not overwrite a file in place.

## Limits

| What | Per address (/64 for IPv6) | Everyone |
|---|---|---|
| `lookup` and `record` reads | 5/s, burst 20 | 20/s |
| New numbers | 1/s | 5/s |
| Registrations | 2/s, burst 16 | 20/s |
| Record uploads | 1/s, burst 8 | 20/s |
| Team uploads | 0.5/s, burst 8 | 5/s |
| New teams | 3, then 1 per 10 min | 20, then 1 per 10 s |
| Team reads | 2/s, burst 20 | 50/s |
| Heartbeats | 5/s, burst 40; 500 computers | 200/s; 10,000 computers |
| Presence queries | 2/s, burst 20 | 100/s |
| Update downloads | 1/s, burst 12; 4 at once | 64 at once |
| Request bodies | 16 at once | 4 MiB held, 10 s to arrive |

Stored at most: 100,000 numbers, 20,000 records (`--max-records`), 1,000 teams
(`--max-teams`). Behind a proxy everyone shares one address.

Someone with many addresses can fill the team, record or presence places, or use
up the shared rates, denying others. A full team store frees only teams unused
for a year.

## Test vectors

With the Ed25519 secret key and the ML-DSA-65 seed both 32 bytes of `0x07`:

| | |
|---|---|
| id | `ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c` |
| fingerprint | `d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa` |
| computer code | `urkg-m4i7-efw7-dtlv-cgcs` |
| team id (as admin) | `aeba27dafc0f2f71e87443a2bcbe27195599c00eef2f1c6f19dec0d4a565ac1d` |

`tests/api.rs` is a working client of everything here.
