# Ajna Remote

Help someone with their computer, or reach your own, from wherever you are.
Ajna Remote runs on Windows, macOS and Linux, and you can control a computer from
your phone.

The picture travels straight from one computer to the other. A small server
helps them find each other and never carries your screen. It's open source, so
you can run that server yourself.

## What you can do

- **Connect with a number.** Read out ten digits, and the person at the other end
  says yes.
- **Reach your own computer.** Let a computer you trust connect with nothing to
  type and nobody to click. Or set a password, and add an authenticator code if
  you like. It can start when you log in.
- **Get things done.** Control the mouse and keyboard, share the clipboard, move
  files, chat, switch screens and record.
- **Stay in charge.** See who is online, who has connected, and block anyone.

## Built for what comes next

Connections use X25519MLKEM768 for key exchange, and computers and servers prove
who they are with ML-DSA-65. These are post-quantum algorithms, chosen so that
traffic recorded today stays private later. [SECURITY.md](SECURITY.md) explains
how it works, including the few places that still use classical cryptography.

## Try it on one machine

You need [Rust](https://rustup.rs) and Node.js 24. On Linux, install the
packages listed in [CONTRIBUTING.md](CONTRIBUTING.md) first. Then:

    scripts/check.sh   # all tests, including whole sessions against the real server
    scripts/sim.sh     # the server and two app windows with a drawn, fake screen

In one window, type the 10-digit number shown in the other and press Connect.
A 6-digit code appears there: type it into the request in the other window, then
Allow. The first time, a second code then appears in that window: type it into
the first.

## Unattended access

On the computer you want to reach, under Settings, Security:

1. Switch on **Start when I log in**.
2. Connect to it once from your other computer. In the request, type the code
   and tick **Let it connect any time without asking me**. For a computer you
   already trust, switch on **Connect without asking** beside it instead.

From then on, clicking that computer in your list opens its screen. To get in
from a computer that was never trusted, use **Password access**.

The app runs in your login session. It cannot be reached while the computer
sleeps, or after a restart until somebody logs in, and on Windows it does not
show the lock screen or administrator prompts.

## Build

| Target | Command (from `app/`, after `npm ci`) |
|---|---|
| macOS | `npm run tauri build` |
| macOS, signed and notarized | `../scripts/build-mac.sh` |
| Windows | `npm run tauri build -- --bundles nsis` |
| Windows, from a Mac | `npm run tauri build -- --runner cargo-xwin --target x86_64-pc-windows-msvc --bundles nsis` |
| Linux | `npm run tauri build -- --bundles deb` |
| Server for Linux (from `server/`) | `cargo zigbuild --release --target x86_64-unknown-linux-musl` |

For Android and iOS, create the platform project first with
`npm run tauri android init` or `npm run tauri ios init`.

## Which server it uses

Release builds use `https://connect.ajna.work`, run by the Ajna Remote
maintainers, and pin its keys. To use your own, run `server/` (see
[server/README.md](server/README.md)) and enter `https://name#key` in Settings on
both computers. To build your own default in, change `LIVE_SERVER` and
`LIVE_SERVER_KEY` in `app/src-tauri/src/net.rs`. Debug builds have no server until
one is given.

## Help us

This is version 0.1. Bug reports are very welcome, especially from Windows and
Linux, and so are pull requests.

## More

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the pieces fit
- [server/API.md](server/API.md): the server's HTTP API
- [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md),
  [THIRD_PARTY.md](THIRD_PARTY.md)

## Licence

MIT or Apache-2.0, at your choice ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE)). Contributions are under the same terms.

The licence does not grant use of the name "Ajna Remote" or its icon to name or
brand another product. If you distribute a changed version, give it its own name
and icon, and its own server.
