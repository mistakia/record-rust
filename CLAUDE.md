# CLAUDE.md

Rust implementation of the Record protocol. It is at the interop-spike stage: proving that a rust-libp2p peer interoperates with the canonical TypeScript record-node and reproduces Record's bytes. The task is `user:task/record/spike-rust-record-node-interop.md`; the migration it gates is `user:task/record/migrate-record-to-rust-implementation.md`.

## Layout

- `crates/record-core` — DAG-CBOR models, content IDs (CIDv1 dag-cbor sha3-512, base58btc), signing (secp256k1 over `sha256(sha256(cbor))`, low-S DER), library addresses, the unixfs-v1-2025 profile.
- `crates/record-net` — libp2p transport (TCP, pnet, noise, yamux, relay client with pnet inside circuits), gossipsub with js-matching message ids, heads exchange, beetswap, index_only replication.
- `crates/record-ffi` — UniFFI surface for Swift; `scripts/build-xcframework.sh` builds the XCFramework.
- `crates/record-interop` — spike-only CLI against a running record-node. Retired at the light-node phase; do not build product features on it.
- `scripts/` — test-node launcher, message-id cross-check, XCFramework build.

## Constraints

- libp2p is pinned to 0.56 because beetswap 0.5 links only against it. Do not bump libp2p without forking beetswap.
- `core2` is patched to its upstream 0.4.0 commit in `Cargo.toml` because every published release is yanked and beetswap's `multihash-codetable` 0.1 needs it.
- Vectors are read from record-docs `spec/fixtures/vectors/*.json` via `RECORD_DOCS_DIR`, defaulting to the sibling `../record-docs`. The spec is normative; never hand-copy expected bytes into this repo.
- A rust-yamux stream window above 1 MiB breaks js peers: rust-yamux rejects frame bodies over 1 MiB, js-yamux sends one frame per write as large as the window allows, and rust-yamux 0.13 auto-tunes the window past 1 MiB on a high-RTT link. `crates/record-net/src/yamux.rs` wraps yamux 0.13 directly with a connection window that caps every stream at 1 MiB, because libp2p-yamux 0.47 exposes no such limit. Do not switch back to libp2p's yamux feature without that cap.
- Model integer-valued protocol numbers as integers, never `f64` — a float changes the DAG-CBOR bytes and every content ID.

## Commands

- `. scripts/rust-env.sh` — put the pinned toolchain on PATH. Where cargo is absent (the fleet's Linux container hosts) it installs a hash-pinned rustup and the `rust-toolchain.toml` toolchain under `${XDG_CACHE_HOME:-$HOME/.cache}/record-rust`; on base-storage set `XDG_CACHE_HOME=/home/node/.cache/base/xdg` first so the install sits on the durable volume. It caps `CARGO_BUILD_JOBS` at 8 unless already set.
- `cargo test --workspace` — unit and vector tests.
- `scripts/run-interop-node.sh start --allow <peer a>,<peer b> [--relayed [--relay-delay-ms <ms>]]` — start a throwaway record-node (behind a local relay with `--relayed`) from the sibling `../record-node` checkout, seed it, and write `node.json`. `--relay-delay-ms 110` puts `scripts/throttle-proxy.py` on the relay leg, the high-RTT link that exercises the yamux window cap; the suite's `fetch-audio` then fails with any uncapped window.
- `scripts/run-interop-suite.sh <node.json> <key dir>` — every live interop check, one PASS or FAIL line each. `record-interop --key-file <dir>/peer-a.key peer-id` prints a peer id to allowlist.
- `scripts/build-xcframework.sh`, then `taskpolicy -c utility xcodebuild test -scheme RecordFFI -destination 'platform=iOS Simulator,name=<device>'` in `ios/RecordFFIPackage` — the Swift surface in the simulator.
