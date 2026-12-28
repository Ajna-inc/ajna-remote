# Patched crates

We carry a few changes to `iroh`, listed here.

## iroh 1.7.0

Upstream: <https://github.com/n0-computer/iroh>, MIT OR Apache-2.0. Changed by
this project, so that the TLS handshake between two computers is signed with
ML-DSA-65:

- `src/tls/pq.rs` (new): `PqIdentity`, and the certificate that ties an ML-DSA
  key to an `EndpointId`.
- `src/tls.rs`, `src/tls/resolver.rs`, `src/tls/verifier.rs`: present and demand
  that certificate instead of the raw Ed25519 key, when one is set.
- `src/endpoint.rs`: `Builder::pq_identity`.
- `src/endpoint/connection.rs`: read the `EndpointId` from such a certificate.
- `Cargo.toml`: `rustls-webpki`.

The `EndpointId` itself, and how endpoints prove it to a relay, are unchanged.
When upgrading iroh, copy the new crate here and apply the changes again.
