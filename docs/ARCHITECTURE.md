# Architecture

    viewer  <------ direct QUIC: picture, input, files, chat ------>  host
       \                                                              /
        +----------- server: numbers, presence, relay ---------------+

There are two programs: the app, on both computers, and a small server.
The server helps two computers find each other. Screen frames and files are sent
only over a direct path; without one the session is refused.

## Parts

| Path | What it is |
|---|---|
| `app/src` | The interface (TypeScript, no framework) |
| `app/src-tauri/src` | Everything else in the app (Rust, Tauri 2) |
| `server/src` | The server: relay (`iroh-relay`), numbers, presence, teams, updates |
| `*/patches` | Upstream crates with the changes this project needs |

## The app's core

| Module | Job |
|---|---|
| `client`, `viewer` | Connecting to another computer |
| `host`, `auth`, `password` | Being connected to, consent, throttling, password proof |
| `identity`, `pq`, `net` | Keys, post-quantum TLS, networking |
| `directory`, `nearby` | Numbers from the server, computers on the local network |
| `protocol` | Messages on the wire (the handshake is described at the top) |
| `desktop`, `capture`, `input`, `stream`, `video`, `encode` | The shared screen |
| `guard`, `own_ui` | Keeping a viewer's input off the app's own windows |
| `files`, `clipboard`, `history` | What their names say |
| `config`, `secrets`, `autostart`, `permissions` | Settings, keystore, start at login |
| `lib` | Tauri commands that join these to the interface |

`desktop::Simulated` is a drawn screen that records input and does not act on it.
The tests in `app/src-tauri/tests` and `scripts/sim.sh` use it.

## One connection

1. The viewer looks up the number; the server's answer is signed with both of its
   keys.
2. They connect over QUIC with a post-quantum TLS 1.3 handshake.
3. Each side proves its ML-DSA identity over that session.
4. The viewer proves a password, or a person at the host accepts and the two
   check codes are exchanged.
5. The host sends the screen and applies only what it has allowed.
