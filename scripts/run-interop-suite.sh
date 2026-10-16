#!/usr/bin/env bash
# Run every interop check against the node described by a node.json (written
# by run-interop-node.sh, or by hand for canonical) and print one PASS or FAIL
# line per check. Exits non-zero if any check fails.
#
#   run-interop-suite.sh <node.json> <key dir> [--entry-limit <count>] [--skip-gossip]
#
# The key dir holds peer-a.key and peer-b.key, the two Rust peers that must be
# on the node's peer_allowlist. --entry-limit bounds replication (the canonical
# leg); --skip-gossip leaves out the publish and listen checks, which put a
# message on the node's RECORD topic.
set -uo pipefail
cd "$(dirname "$0")/.."

node_json=$1
key_dir=$2
shift 2
entry_limit=""
skip_gossip=false
while [ $# -gt 0 ]; do
  case "$1" in
    --entry-limit) entry_limit=$2; shift 2 ;;
    --skip-gossip) skip_gossip=true; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done

cargo build -q -p record-interop
interop=target/debug/record-interop
field() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$node_json" "$1"; }
multiaddr=$(field multiaddr)
library=$(field library_address)
api=$(field api)
work_dir=$(mktemp -d)
failures=0
check() {
  local output
  output=$("$@" 2>"$work_dir/last.err") || failures=$((failures + 1))
  echo "$output"
  [[ "$output" == PASS* ]] || tail -5 "$work_dir/last.err" >&2
}
peer_a=(--key-file "$key_dir/peer-a.key" --timeout 30)
peer_b=(--key-file "$key_dir/peer-b.key" --timeout 30)

check "$interop" "${peer_a[@]}" connect --peer "$multiaddr" --library "$library"
check "$interop" "${peer_a[@]}" export-message --peer "$multiaddr" --library "$library" --out "$work_dir/messages.json"
check node scripts/check-message-id.mjs "$work_dir/messages.json"

if [ "$skip_gossip" = false ]; then
  "$interop" "${peer_b[@]}" listen --peer "$multiaddr" --topic RECORD >"$work_dir/listen.out" 2>&1 &
  listen_pid=$!
  sleep 4
  check "$interop" "${peer_a[@]}" publish --peer "$multiaddr" --topic RECORD --data '{"interop":"record-rust peer a"}'
  wait "$listen_pid" || true
  listen_line=$(tail -1 "$work_dir/listen.out")
  echo "$listen_line"
  [[ "$listen_line" == PASS* ]] || failures=$((failures + 1))
fi

limit_args=()
[ -n "$entry_limit" ] && limit_args=(--entry-limit "$entry_limit")
replicate_line=$("$interop" "${peer_a[@]}" replicate --peer "$multiaddr" --library "$library" "${limit_args[@]}" 2>"$work_dir/last.err")
echo "$replicate_line"
[[ "$replicate_line" == PASS* ]] || { failures=$((failures + 1)); tail -5 "$work_dir/last.err" >&2; }
# A walk the entry limit stopped must have verified exactly that many entries;
# a complete walk must agree with the node's own live-key count and heads.
if [[ "$replicate_line" == *"stopped at the entry limit"* ]]; then
  if [[ "$replicate_line" == *"verified $entry_limit entries"* ]]; then
    echo "PASS replicate-limit: stopped after exactly $entry_limit verified entries"
  else
    echo "FAIL replicate-limit: stopped at the limit without $entry_limit verified entries"
    failures=$((failures + 1))
  fi
elif [[ "$replicate_line" == PASS* ]] && curl -sf "$api/libraries" >/dev/null 2>&1; then
  comparison=$(curl -sf "$api/libraries" | python3 -I -c '
import json, re, sys
library_address, line = sys.argv[1], sys.argv[2]
library = next(item for item in json.load(sys.stdin) if item["address"] == library_address)
live_keys = int(re.search(r"(\d+) live keys", line).group(1))
heads = int(re.search(r"(\d+) heads", line).group(1))
node_length, node_heads = library["length"], len(library["heads"])
verdict = "PASS" if (live_keys, heads) == (node_length, node_heads) else "FAIL"
print(f"{verdict} replicate-matches-node: {live_keys} live keys and {heads} heads; the node reports length {node_length} and {node_heads} heads")
' "$library" "$replicate_line")
  echo "$comparison"
  [[ "$comparison" == PASS* ]] || failures=$((failures + 1))
fi

for audio_cid in $(python3 -I -c 'import json,sys; print(" ".join(a["cid"] for a in json.load(open(sys.argv[1]))["audio"]))' "$node_json"); do
  check "$interop" "${peer_a[@]}" fetch-audio --peer "$multiaddr" --cid "$audio_cid" --out "$work_dir/$audio_cid"
  if [ -n "$api" ] && curl -sf -o "$work_dir/$audio_cid.node" "$api/audio/$audio_cid" 2>/dev/null; then
    if cmp -s "$work_dir/$audio_cid" "$work_dir/$audio_cid.node"; then
      echo "PASS audio-bytes: $audio_cid equals the node's GET /api/audio"
    else
      echo "FAIL audio-bytes: $audio_cid differs from the node's GET /api/audio"
      failures=$((failures + 1))
    fi
  fi
done

rm -rf "$work_dir"
echo "$failures failed"
[ "$failures" -eq 0 ]
