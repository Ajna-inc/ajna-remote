# relay-server

The small server behind Ajna Remote. It gives each computer a number and helps
two computers connect directly. Screens and files do not go through it. It is
built on [`iroh-relay`](https://github.com/n0-computer/iroh) and licensed MIT or
Apache-2.0.

## What it does

- TLS with post-quantum key exchange (X25519MLKEM768) only, and an ML-DSA-65
  certificate of the server's own key for the app.
- QUIC address discovery, so peers learn their public address.
- At most `--max-clients` clients (default 2000).
- At most `--client-bytes-per-sec` from each (default 64 KiB/s).
- At most 32 MiB queued in total (see `patches/README.md`).
- Gives each computer a 10-digit number (`/v1/register`, `/v1/lookup`), kept in
  the file named by `--directory` (default `numbers.txt`). Only the owner of
  both of a computer's keys (Ed25519 and ML-DSA-65) can set its entry, and the
  server signs its answers with its own two keys (below). At most 100,000 entries, unused ones expire after 90
  days, lookups are limited to 20 a second in all and 5 a second from one
  address (one /64 for IPv6). Behind a proxy everyone shares one address.
- Signed number records, teams without accounts, presence and update file
  hosting: see [API.md](API.md).

Teams and records are kept in `--data` (default: the numbers file's name plus
`.data`); back it up with the numbers file. Run one server per folder. To host
updates, pass `--updates DIR`; never put a signing key in it or on this machine.

## Run

    cargo build --release

    # Local testing: plain HTTP on 127.0.0.1:3340, no address discovery
    ./target/release/relay-server --dev

    # Public server for the app: no domain certificate needed
    ./target/release/relay-server

    # Also a Let's Encrypt certificate, for browsers and health checks
    ./target/release/relay-server --domain relay.example.com --email you@example.com

    # Or the same with your own certificate
    ./target/release/relay-server --cert fullchain.pem --key privkey.pem

Apps are always given a self-signed ML-DSA-65 certificate made from the
server's key (below), and accept nothing else. `--domain`, or `--cert` and
`--key`, add a second certificate that goes only to clients which cannot verify
ML-DSA. Without either, those clients are refused.

## The server's keys

The server signs what it says about numbers with an Ed25519 and an ML-DSA-65
key, kept in `--key-file` (default: the numbers file's name plus `.key`), made
on first start, readable only by its owner. The ML-DSA key is also the key of
the certificate apps are given. Apps pin both, and believe neither a connection
nor an answer for a web certificate.

    ./target/release/relay-server --key-file server.key --print-key

prints the value apps need. **Back the file up**: with it lost or replaced, every
app refuses the server until it is rebuilt or its setting changed. A damaged
file stops the server rather than being replaced. Whoever has the file can
impersonate the server to the apps.

Open TCP 443 and UDP 7842, and TCP 80 for the plain connectivity check. On Linux, ports below 1024 need
`setcap cap_net_bind_service=+ep` on the binary, or equivalent.

Point the app at it in Settings on both computers, as
`https://relay.example.com#<server key>`, the key being what the server prints
when it starts. The app's own server needs no key typed: it is
built in (`LIVE_SERVER_KEY` in `app/src-tauri/src/net.rs`).

## How big a machine

A small one. In our tests it used about 6 MB when idle, and about 180 MB with
100,000 numbers stored and 2,000 clients connected (macOS, loopback). Lower
`--max-clients` or `--max-teams` if you have less to spare. `examples/load.rs`
lets you measure it yourself.

Build a Linux binary from any machine with
`cargo zigbuild --release --target x86_64-unknown-linux-musl`.

## Running it in public

- Add a firewall rule to limit how fast new connections can arrive.
- The relay needs no sign-in: anyone who knows the address can use it, within the
  limits above.
