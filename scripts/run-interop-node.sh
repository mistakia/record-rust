#!/usr/bin/env bash
# Start a throwaway TypeScript record-node for interop checks, seed its own
# library with two tracks, and write what the Rust peer needs to node.json.
#
#   run-interop-node.sh start --allow <peer id>[,<peer id>...] [--relayed [--relay-delay-ms <ms>]] [--state-dir <dir>]
#   run-interop-node.sh stop [--state-dir <dir>]
#
# Public mode listens on loopback TCP. --relayed mirrors canonical: a public
# relay node that grants reservations only to the target, and the target in
# relayed mode behind it, reachable only through a circuit. --relay-delay-ms
# routes the target's relay leg through throttle-proxy.py with that one-way
# delay, the high-RTT link canonical's VPS relay has. Uses the sibling
# record-node checkout and the chirp fixture from the sibling record-docs.
set -euo pipefail
# Command substitutions such as $(seed_library) keep errexit.
shopt -s inherit_errexit

script_dir=$(cd "$(dirname "$0")" && pwd)
active_dir=$(cd "$script_dir/../.." && pwd)
record_node_dir=${RECORD_NODE_DIR:-$active_dir/record-node}
record_docs_dir=${RECORD_DOCS_DIR:-$active_dir/record-docs}
state_dir=${USER_BASE_DIRECTORY:-$HOME}/tmp/record-interop-node
target_api_port=4110
target_p2p_port=4111
relay_api_port=4120
relay_p2p_port=4121
relay_link_port=4122

command=${1:-}
shift || true
allow=""
relayed=false
relay_delay_ms=""
while [ $# -gt 0 ]; do
  case "$1" in
    --allow) allow=$2; shift 2 ;;
    --relayed) relayed=true; shift ;;
    --relay-delay-ms) relay_delay_ms=$2; shift 2 ;;
    --state-dir) state_dir=$2; shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done

[ -z "$relay_delay_ms" ] || [ "$relayed" = true ] || { echo "--relay-delay-ms needs --relayed" >&2; exit 2; }

# Stop a role's node and wait until it has exited, so its data dir and ports
# are free before anything reuses them.
stop_role() {
  local pid_file="$state_dir/$1.pid" pid
  [ -f "$pid_file" ] || return 0
  pid=$(cat "$pid_file")
  kill "$pid" 2>/dev/null || true
  for _ in $(seq 1 50); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
  done
  kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
  rm -f "$pid_file"
}

wait_for_api() {
  local port=$1
  for _ in $(seq 1 120); do
    curl -sf "http://127.0.0.1:$port/api/settings" >/dev/null && return 0
    sleep 0.5
  done
  echo "record-node on port $port did not start; see $state_dir/*.log" >&2
  exit 1
}

# write_config <role> <api port> <network json>
write_config() {
  python3 -I - "$state_dir/$1.config.json" "$2" "$state_dir/$1-data" "$3" <<'PY'
import json, sys
path, port, data_dir, network = sys.argv[1], int(sys.argv[2]), sys.argv[3], json.loads(sys.argv[4])
json.dump({"host": "127.0.0.1", "port": port, "data_dir": data_dir, "announce": False,
           "allow_toolchain_mismatch": True, "network": network}, open(path, "w"), indent=2)
PY
}

start_role() {
  local role=$1 port=$2
  (cd "$record_node_dir" || exit 1; DEBUG="${RECORD_NODE_DEBUG:-}" nohup node dist/cli.js --config "$state_dir/$role.config.json" </dev/null >"$state_dir/$role.log" 2>&1 &
    echo $! >"$state_dir/$role.pid")
  wait_for_api "$port"
}

settings_field() {
  curl -sf "http://127.0.0.1:$1/api/settings" | python3 -I -c "import json,sys; print(json.load(sys.stdin)['$2'])"
}

seed_library() {
  local api="http://127.0.0.1:$target_api_port/api"
  local library long_flac
  library=$(curl -sf "$api/identity" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["own_library_address"])')
  long_flac="$state_dir/noise-30s.flac"
  # Noise does not compress, so 30 s of stereo FLAC spans several 1 MiB chunks.
  [ -f "$long_flac" ] || ffmpeg -loglevel error -f lavfi -i "anoisesrc=duration=30:color=pink:sample_rate=44100:amplitude=0.5" \
    -f lavfi -i "sine=frequency=440:duration=30" -filter_complex "amix=inputs=2,aformat=channel_layouts=stereo" \
    -c:a flac "$long_flac"
  curl -sf -o /dev/null -F "library_address=$library" \
    -F "files=@$record_docs_dir/spec/fixtures/audio/chirp-10s.flac" -F "files=@$long_flac" "$api/import/file"
  local count=0
  for _ in $(seq 1 240); do
    count=$(curl -sf -G "$api/tracks" --data-urlencode "library_addresses=$library" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)["items"]))')
    [ "$count" -ge 2 ] && break
    sleep 0.5
  done
  [ "$count" -ge 2 ] || { echo "ingest did not finish; see $state_dir/target.log" >&2; exit 1; }

  # Grow the log past one entry per key: label both tracks, unlabel one, and
  # ingest then delete a third track so the walk meets a DEL.
  local track_ids short_flac short_id
  track_ids=$(curl -sf -G "$api/tracks" --data-urlencode "library_addresses=$library" | python3 -I -c 'import json,sys; print(" ".join(t["id"] for t in json.load(sys.stdin)["items"]))')
  for track_id in $track_ids; do
    curl -sf -o /dev/null -X PATCH -H 'content-type: application/json' \
      -d "{\"add\":[\"interop\",\"seed\"],\"library_address\":\"$library\"}" "$api/tracks/$track_id/tags"
  done
  curl -sf -o /dev/null -X PATCH -H 'content-type: application/json' \
    -d "{\"remove\":[\"seed\"],\"library_address\":\"$library\"}" "$api/tracks/${track_ids%% *}/tags"
  short_flac="$state_dir/sweep-8s.flac"
  [ -f "$short_flac" ] || ffmpeg -loglevel error -f lavfi -i "aevalsrc=sin(2*PI*(200+150*t)*t):d=8:s=44100" -c:a flac "$short_flac"
  curl -sf -o /dev/null -F "library_address=$library" -F "files=@$short_flac" "$api/import/file"
  for _ in $(seq 1 240); do
    count=$(curl -sf -G "$api/tracks" --data-urlencode "library_addresses=$library" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)["items"]))')
    [ "$count" -ge 3 ] && break
    sleep 0.5
  done
  [ "$count" -ge 3 ] || { echo "third ingest did not finish; see $state_dir/target.log" >&2; exit 1; }
  short_id=$(curl -sf -G "$api/tracks" --data-urlencode "library_addresses=$library" | python3 -I -c '
import json, sys
seeded = set(sys.argv[1].split())
print(next(t["id"] for t in json.load(sys.stdin)["items"] if t["id"] not in seeded))' "$track_ids")
  [ -n "$short_id" ] || { echo "the third track was not found after ingest" >&2; exit 1; }
  curl -sf -o /dev/null -X DELETE -G "$api/tracks/$short_id" --data-urlencode "library_address=$library"
  echo "$library"
}

case "$command" in
  stop)
    stop_role target
    stop_role relay
    stop_role relay-link
    ;;
  start)
    [ -n "$allow" ] || { echo "--allow <peer id> is required" >&2; exit 2; }
    stop_role target
    stop_role relay
    stop_role relay-link
    rm -rf "$state_dir/target-data" "$state_dir/relay-data"
    mkdir -p "$state_dir"
    allow_json=$(python3 -I -c 'import json,sys; print(json.dumps([p for p in sys.argv[1].split(",") if p]))' "$allow")
    # loopback_network <port> <relay_server json> [<peer_allowlist json>]
    loopback_network() {
      local allowlist=""
      [ -n "${3:-}" ] && allowlist=",\"peer_allowlist\":$3"
      echo "{\"mode\":\"public\",\"listen\":[\"/ip4/127.0.0.1/tcp/$1\"],\"announce_addresses\":[],\"bootstrap\":[],\"mdns\":false,\"dht\":false,\"upnp\":false,\"mainline_rendezvous\":false,\"relay_server\":$2$allowlist}"
    }

    # Seed in public mode; a relayed target keeps the same data dir and key.
    write_config target "$target_api_port" "$(loopback_network "$target_p2p_port" false "$allow_json")"
    start_role target "$target_api_port"
    library=$(seed_library)
    target_peer_id=$(settings_field "$target_api_port" peer_id)
    multiaddr="/ip4/127.0.0.1/tcp/$target_p2p_port/p2p/$target_peer_id"
    relay_peer_id=""

    if [ "$relayed" = true ]; then
      stop_role target
      write_config relay "$relay_api_port" \
        "$(loopback_network "$relay_p2p_port" "{\"allowed_peer_ids\":[\"$target_peer_id\"]}")"
      start_role relay "$relay_api_port"
      relay_peer_id=$(settings_field "$relay_api_port" peer_id)
      relay_address="/ip4/127.0.0.1/tcp/$relay_p2p_port/p2p/$relay_peer_id"
      target_relay_address=$relay_address
      if [ -n "$relay_delay_ms" ]; then
        nohup python3 -I "$script_dir/throttle-proxy.py" "$relay_link_port" "$relay_p2p_port" 1000000000 "$relay_delay_ms" \
          </dev/null >"$state_dir/relay-link.log" 2>&1 &
        echo $! >"$state_dir/relay-link.pid"
        target_relay_address="/ip4/127.0.0.1/tcp/$relay_link_port/p2p/$relay_peer_id"
      fi
      write_config target "$target_api_port" \
        "{\"mode\":\"relayed\",\"relay_address\":\"$target_relay_address\",\"listen\":[],\"announce_addresses\":[],\"bootstrap\":[],\"mdns\":false,\"dht\":false,\"upnp\":false,\"mainline_rendezvous\":false,\"relay_server\":false,\"peer_allowlist\":$allow_json}"
      start_role target "$target_api_port"
      reserved=false
      for _ in $(seq 1 60); do
        if settings_field "$target_api_port" addresses | grep -q p2p-circuit; then
          reserved=true
          break
        fi
        sleep 0.5
      done
      [ "$reserved" = true ] || { echo "the relayed target got no circuit address; see $state_dir/*.log" >&2; exit 1; }
      multiaddr="$relay_address/p2p-circuit/p2p/$target_peer_id"
    fi

    curl -sf -G "http://127.0.0.1:$target_api_port/api/tracks" --data-urlencode "library_addresses=$library" | python3 -I -c '
import json, sys
tracks = json.load(sys.stdin)["items"]
json.dump({"api": "http://127.0.0.1:" + sys.argv[1] + "/api", "peer_id": sys.argv[2], "multiaddr": sys.argv[3],
           "relay_peer_id": sys.argv[4] or None, "library_address": sys.argv[5],
           "audio": [{"cid": t["audio_cid"], "size_bytes": t["audio_size_bytes"]} for t in tracks]},
          open(sys.argv[6], "w"), indent=2)' "$target_api_port" "$target_peer_id" "$multiaddr" "$relay_peer_id" "$library" "$state_dir/node.json"
    cat "$state_dir/node.json"
    ;;
  *)
    echo "usage: $0 start --allow <peer id>[,...] [--relayed [--relay-delay-ms <ms>]] [--state-dir <dir>] | stop [--state-dir <dir>]" >&2
    exit 2
    ;;
esac
