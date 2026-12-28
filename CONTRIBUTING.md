# Contributing

Glad you're here. Small fixes, bug reports and bigger ideas are all welcome. For
something large, open an issue first so we can talk it through.

## Setup

Rust (stable) and Node.js 24. On Ubuntu 24.04 also:

    sudo apt-get install build-essential pkg-config cmake nasm clang libclang-dev \
      libwebkit2gtk-4.1-dev libxdo-dev libssl-dev libayatana-appindicator3-dev \
      librsvg2-dev libpipewire-0.3-dev libspa-0.2-dev libwayland-dev libxcb1-dev \
      libxcb-randr0-dev libxcb-shm0-dev libxrandr-dev libdbus-1-dev libegl-dev \
      libgbm-dev libdrm-dev

## Before a pull request

    (cd server && cargo fmt --check)
    (cd app/src-tauri && cargo fmt --check)
    scripts/check.sh

`scripts/check.sh` builds the server and runs its tests, runs the app's tests
(whole sessions with a drawn screen against that server), then the interface
tests and build. It captures nothing and controls nothing.

## Guidelines

- Keep a change to one thing, and add a test that fails without it.
- Comments say why, not what. Every `unsafe` block says why it is sound.
- A change to the wire protocol raises the version in `protocol::ALPN`.
- The `screenshare/...` strings are part of the protocol; do not rename them.
- Anything that changes what protects a connection must update `SECURITY.md`.
- Changes to the patched crates are listed in their `patches/README.md`.
