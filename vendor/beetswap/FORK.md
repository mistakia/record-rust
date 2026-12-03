# beetswap fork

This is beetswap 0.5.0 from github.com/eigerco/beetswap at commit
`532abd6cf0d8e901113bfc8a21c5d1ca0244944b` (the crate's `.cargo_vcs_info.json`),
moved onto libp2p 0.57.1 and multihash-codetable 0.2.2. Upstream 0.5.0 pins
libp2p-swarm 0.47, which holds libp2p at 0.56, and multihash-codetable 0.1, which
needs the yanked `core2`. Licensed Apache-2.0 (`LICENSE`), as upstream.

## What differs from upstream

Every `.rs` file is byte-identical to the 0.5.0 crate. The differences:

- `Cargo.toml` is the crate's `Cargo.toml.orig`, with:
  - `libp2p-core` 0.43.1 to 0.44, `libp2p-identity` 0.2.12 to 0.3, `libp2p-swarm` 0.47 to 0.48,
    `multihash-codetable` 0.1 to 0.2.2;
  - dev-dependencies `libp2p` 0.56.0 to 0.57.1, `libp2p-stream` 0.4.0-alpha to 0.5.0-alpha,
    `libp2p-swarm-test` 0.6.0 to 0.7.0, and `multihash-codetable` 0.2.2 without the `digest`
    feature, which 0.2 no longer has (its `MultihashDigest` is always built);
  - a `[lints.clippy]` table allowing `useless_conversion`, upstream's one finding under the
    workspace's `clippy -D warnings` (`src/client.rs`, `put_many_keyed(blocks.clone().into_iter())`).
- `rustfmt.toml` is added and empty of settings, so `cargo fmt --all` formats this crate with
  rustfmt defaults, as upstream does, instead of the workspace's `max_width = 120`.
- Not copied: `.github/`, `.gitignore`, the crate's `Cargo.lock` (the workspace lock governs)
  and its generated `Cargo.toml`.

## Tests

CI runs this crate's unit tests only (`cargo test -p beetswap --lib`). Its integration tests in
`tests/bitswap.rs` are upstream's and time-sensitive: they wait on fixed 200 to 300 ms sleeps and
a request with no timeout. On two cores with six runs in parallel, 10 of 300 runs of the file
failed (2026-12-03): `test_chain_of_nodes` and `test_node_with_data_coming_online` missed their
sleeps, and `test_client_request`, `test_server_request`, `test_node_with_data_coming_online` and
`test_node_wishlist_updates` hung, as `test_node_with_invalid_data` once did in about 31 workspace runs. Run them at a refresh, on an idle machine.

## Refresh

1. Get the new release's source: the unpacked crate under `$CARGO_HOME/registry/src/` once any
   manifest has resolved it, or upstream's tag. Note its commit from the crate's
   `.cargo_vcs_info.json`.
2. Replace `src/`, `tests/`, `examples/`, `LICENSE`, `README.md`, `CHANGELOG.md` and
   `regen-proto.sh` with the release's, and `Cargo.toml` with its `Cargo.toml.orig`.
3. Reapply the manifest changes above that the release still needs, and drop the ones it made
   moot; if upstream now supports the workspace's libp2p, delete this fork and depend on the
   crate.
4. Run `cargo test -p beetswap`, its integration tests included, `cargo clippy --workspace --all-targets -- -D warnings` and
   `cargo tree -i core2`, then update the commit and the list above.
