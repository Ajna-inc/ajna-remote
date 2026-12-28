# Patched crates

We carry a few changes to `iroh-relay`, listed here.

## iroh-relay 1.7.0

Upstream: <https://github.com/n0-computer/iroh>, MIT OR Apache-2.0 (licences kept
in the folder). Changed by this project:

- `src/server/client.rs`: one 32 MiB byte budget shared by all client send
  queues. Packets over it are dropped, like packets for a full queue.
- `src/protos/relay.rs`: `PER_CLIENT_SEND_QUEUE_DEPTH` 512 → 32.

- `src/server.rs`, `src/server/http_server.rs`: `RelayConfig::app`, one async
  handler for `/v1/` and `/updates/` on the relay's own port and TLS, given the
  caller's address. A response marked `LongResponse` gets 15 minutes instead of
  the 30 s every other request has. HTTP/1 read buffer capped at 64 KiB.
- `src/server.rs`: the connection to Let's Encrypt uses ring's usual key
  exchanges. Our X25519MLKEM768-only list does
  not work for that connection.

- `src/server.rs`: `TlsConfig::preferred` and `PreferredCert`, so the server's
  ML-DSA-65 certificate goes to clients that offer ML-DSA-65 and the Let's
  Encrypt one to the rest.

Queues used to be limited by packet count only, so clients that stopped reading
could use a lot of memory. The shared budget puts a ceiling on it. If it fills
up, relayed packets are dropped until those clients time out, and QUIC sends
them again.

When upgrading iroh, copy the new crate here and apply the changes again.
