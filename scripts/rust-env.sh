# Source this file to put the pinned Rust toolchain on PATH:
#
#   . scripts/rust-env.sh
#
# If cargo is already on PATH (a developer's own rustup, or CI's), it is used as
# is and only the job cap below is applied. Otherwise rustup and the toolchain in
# rust-toolchain.toml are installed under ${XDG_CACHE_HOME:-$HOME/.cache}/record-rust
# on first use. On the fleet's container hosts XDG_CACHE_HOME is a durable volume,
# so the install survives a container cycle while $HOME does not. rustup-init is
# checked by SHA-256 against the pin below.
#
# CARGO_BUILD_JOBS defaults to 8: a default-width build on a 64-core host shares
# one memory ceiling with every other session, and Rust jobs peak near 1.5-2 GB.
# Set CARGO_BUILD_JOBS before sourcing to override.

RECORD_RUSTUP_VERSION=1.29.3
RECORD_RUSTUP_SHA256_LINUX_X86_64=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}"

record_rust_env() {
  if command -v cargo >/dev/null 2>&1 && [ -z "${RECORD_RUST_HOME:-}" ]; then
    return 0
  fi
  RECORD_RUST_HOME="${RECORD_RUST_HOME:-${XDG_CACHE_HOME:-$HOME/.cache}/record-rust}"
  export RECORD_RUST_HOME
  export RUSTUP_HOME="$RECORD_RUST_HOME/rustup"
  export CARGO_HOME="$RECORD_RUST_HOME/cargo"
  case ":$PATH:" in
    *":$CARGO_HOME/bin:"*) ;;
    *) export PATH="$CARGO_HOME/bin:$PATH" ;;
  esac
  [ -x "$CARGO_HOME/bin/rustup" ] && return 0

  if [ "$(uname -s)-$(uname -m)" != Linux-x86_64 ]; then
    echo "rust-env: no pinned rustup for $(uname -s)-$(uname -m); install rustup yourself" >&2
    return 1
  fi
  echo "rust-env: installing rustup $RECORD_RUSTUP_VERSION into $RECORD_RUST_HOME" >&2
  _tmp=$(mktemp -d) || return 1
  if curl -fsSL --proto '=https' -o "$_tmp/rustup-init" \
      "https://static.rust-lang.org/rustup/archive/$RECORD_RUSTUP_VERSION/x86_64-unknown-linux-gnu/rustup-init" &&
    echo "$RECORD_RUSTUP_SHA256_LINUX_X86_64  $_tmp/rustup-init" | sha256sum -c --quiet - &&
    chmod 0755 "$_tmp/rustup-init" &&
    "$_tmp/rustup-init" -y --quiet --no-modify-path --profile minimal --default-toolchain none; then
    rm -rf "$_tmp"
  else
    rm -rf "$_tmp"
    echo "rust-env: rustup install failed" >&2
    return 1
  fi
}

record_rust_env
