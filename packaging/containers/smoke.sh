#!/usr/bin/env bash
set -euo pipefail

image=${1:?usage: smoke.sh IMAGE [IMPLEMENTATION]}
implementation=${2:-}
uid=$(docker run --rm --entrypoint id "$image" -u)
test "$uid" != 0
if [[ -n $implementation ]]; then
  label=$(docker image inspect --format '{{index .Config.Labels "io.github.zhongkechen.rustle-sync.implementation"}}' "$image")
  test "$label" = "$implementation"
  case "$implementation" in
    rust)
      magic=$(docker run --rm --entrypoint sh "$image" -c 'od -An -tx1 -N4 /usr/local/bin/rustle-sync | tr -d " \n"')
      test "$magic" = "7f454c46"
      docker run --rm --entrypoint sh "$image" -c '! command -v python3 >/dev/null 2>&1'
      ;;
    python)
      shebang=$(docker run --rm --entrypoint head "$image" -n 1 /usr/local/bin/rustle-sync)
      [[ $shebang == '#!'*python* ]]
      docker run --rm --entrypoint python3 "$image" -c 'import rustle_sync; assert rustle_sync.__version__'
      ;;
    *)
      echo "Unsupported implementation: $implementation" >&2
      exit 1
      ;;
  esac
fi
docker run --rm "$image" --help >/dev/null
test "$(docker run --rm --entrypoint printenv "$image" RUSTLE_SYNC_CONTAINER)" = 1

cid=
config_dir=$(mktemp -d)
cleanup() {
  if [[ -n $cid ]]; then
    docker rm -fv "$cid" >/dev/null
  fi
}
trap 'cleanup; rm -rf -- "$config_dir"' EXIT

verify() {
  local path=$1 pattern=$2
  shift 2
  local address body
  address=$(docker port "$cid" 8888/tcp)
  for attempt in {1..30}; do
    if body=$(curl --fail --silent --max-time 2 "$@" "http://$address$path") &&
       grep -qF -- "$pattern" <<<"$body"; then
      return 0
    fi
    sleep 1
  done
  echo "Failed to serve $path from $image" >&2
  docker logs "$cid" >&2
  return 1
}

# Default container start is passwordless, matching the macOS app.
cid=$(docker run --detach --publish 127.0.0.1::8888 "$image")
verify /gui/ /gui/app.js
verify /gui/app.css 'body'
verify /gui/app.js 'fetch('
verify /api/v2/folders '"folders"'
cleanup
cid=

# Documented host-network start binds management to loopback and stays passwordless.
host_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
peer_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
cid=$(docker run --detach --network host "$image" \
  serve --config /config/rustle-sync.json --storage /data \
  --listen "127.0.0.1:${peer_port}" --http "127.0.0.1:${host_port}")
verify_host() {
  local path=$1 pattern=$2
  local body
  for attempt in {1..30}; do
    if body=$(curl --fail --silent --max-time 2 "http://127.0.0.1:${host_port}${path}") &&
       grep -qF -- "$pattern" <<<"$body"; then
      return 0
    fi
    sleep 1
  done
  echo "Failed to serve $path from host-network $image" >&2
  docker logs "$cid" >&2
  return 1
}
verify_host /gui/ /gui/app.js
verify_host /api/v2/folders '"folders"'
lan_ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}')
if [[ -n ${lan_ip:-} && $lan_ip != 127.0.0.1 ]]; then
  if curl --fail --silent --max-time 2 "http://${lan_ip}:${host_port}/gui/" >/dev/null; then
    echo "Host-network management port is reachable on $lan_ip" >&2
    docker logs "$cid" >&2
    exit 1
  fi
fi
cleanup
cid=

password=$(openssl rand -hex 24)
printf '{"webui":{"login":"smoke","password":"%s"}}\n' "$password" > "$config_dir/rustle-sync.json"
chmod 0644 "$config_dir/rustle-sync.json"
cid=$(docker run --detach --publish 127.0.0.1::8888 \
  --mount "type=bind,src=$config_dir/rustle-sync.json,dst=/config/rustle-sync.json,readonly" "$image")
verify /gui/ /gui/app.js --user "smoke:$password"
verify /gui/app.css 'body' --user "smoke:$password"
verify /gui/app.js 'fetch(' --user "smoke:$password"
cleanup
cid=

cid=$(docker run --detach --publish 127.0.0.1::8888 "$image" \
  hub --no-tracker --no-relay --conf 0.0.0.0:8888)
verify /link '<html'
