#!/usr/bin/env bash
set -euo pipefail

image=${1:?usage: smoke.sh IMAGE}
uid=$(docker run --rm --entrypoint id "$image" -u)
test "$uid" != 0
docker run --rm "$image" --help >/dev/null

cid=
config_dir=$(mktemp -d)
password=$(openssl rand -hex 24)
printf '{"webui":{"login":"smoke","password":"%s"}}\n' "$password" > "$config_dir/rustle-sync.json"
chmod 0644 "$config_dir/rustle-sync.json"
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
