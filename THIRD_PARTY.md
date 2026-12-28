# Third-party software

## Copied into this repository

| Folder | Crate | Upstream | Licence | Changes |
|---|---|---|---|---|
| `app/src-tauri/patches/iroh` | iroh 1.7.0 | <https://github.com/n0-computer/iroh> | MIT or Apache-2.0 | `patches/README.md` |
| `server/patches/iroh-relay` | iroh-relay 1.7.0 | same | MIT or Apache-2.0 | `patches/README.md` |

Each folder keeps its licence files, including `LICENSE-BSD3` for the parts that
upstream took from other projects.

## Dependencies

Rust and npm dependencies are listed in the `Cargo.lock` and
`package-lock.json` files, each under its own licence. Most are MIT or
Apache-2.0; some are MPL-2.0, BSD, ISC, Zlib or Unicode. A binary release has to
carry their notices.
