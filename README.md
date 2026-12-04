# record-rust

The Rust implementation of the Record Protocol v2: a node that keeps signed, append-only libraries of audio entries, ingests audio, replicates with other peers over libp2p, and serves the chapter 7 HTTP and WebSocket API. It replaces [record-node](https://github.com/mistakia/record-node), the TypeScript reference implementation, and reads and writes a record-node data directory unchanged.

The spec in [record-docs](https://github.com/mistakia/record-docs) is authoritative. Its conformance suite and JSON vectors define what the node must do, and CI runs both against every commit.

## Capabilities

- **Protocol core** — canonical DAG-CBOR encoding, content IDs, secp256k1 signing, capabilities and access-control chains, and the oplog merge with its accepted, inert and rejected verdicts, with no I/O, in `record-core`.
- **Storage** — record-node's blockstore, datastore, encrypted peer key, `libraries.json` and access tokens, read and written in their own formats under the data directory's exclusive lock.
- **API** — chapter 7 over HTTP and WebSocket, with access tokens for a remote listener.
- **Ingest** — fingerprints, decoding, tag stripping and metadata through ffmpeg 9.1 and fpcalc 1.6.2, for local files, CIDs and URLs.
- **Networking** — public, relayed and masked (Tor) modes, gossipsub announcements, heads exchange and bounded traversal, bitswap, the DHT, mainline rendezvous and local-network discovery.
- **Mobile** — a UniFFI surface in `record-ffi` for an embedded node on iOS.

## Related

- [record-docs](https://github.com/mistakia/record-docs) — the spec, the conformance suite and the node contract.
- [record-node](https://github.com/mistakia/record-node) — the TypeScript reference implementation this node replaces.

## License

MIT. See `LICENSE.md`.
