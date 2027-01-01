#!/usr/bin/env bash
# Validate the Compose examples and, when an image is supplied, start them.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
image=${1:-}
workdir=$(mktemp -d)
project="rustle-compose-smoke-$$"
hub_project="$project-hub"
password=$(openssl rand -hex 24)

cleanup() {
  if [[ -n ${image} ]]; then
    docker compose -p "$project" --project-directory "$workdir" -f "$workdir/compose.yaml" \
      down -v --remove-orphans >/dev/null 2>&1 || true
    docker compose -p "$hub_project" --project-directory "$workdir" -f "$workdir/compose.hub.yaml" \
      down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf -- "$workdir"
}
trap cleanup EXIT

cp "$root/compose.yaml" "$root/compose.hub.yaml" "$workdir/"
install -d -m 700 "$workdir/rustle-config"
printf '{"directory_root":"/shares","webui":{"login":"smoke","password":"%s"}}\n' "$password" \
  > "$workdir/rustle-config/rustle-sync.json"
chmod 0644 "$workdir/rustle-config/rustle-sync.json"
install -d -m 0777 "$workdir/shares"

compose() {
  docker compose --project-directory "$workdir" "$@"
}

compose -p "$project" -f "$workdir/compose.yaml" config >/dev/null
compose -p "$hub_project" -f "$workdir/compose.hub.yaml" config >/dev/null

if [[ -z $image ]]; then
  exit 0
fi

export RUSTLE_SYNC_IMAGE=$image
compose -p "$project" -f "$workdir/compose.yaml" up -d --pull never

address=
body=
for _ in {1..30}; do
  address=$(compose -p "$project" -f "$workdir/compose.yaml" port daemon 8888 || true)
  if [[ -n $address ]] &&
     body=$(curl --fail --silent --max-time 2 --user "smoke:$password" "http://$address/gui/") &&
     grep -qF -- '/gui/app.js' <<<"$body"; then
    break
  fi
  sleep 1
done
grep -qF -- '/gui/app.js' <<<"$body"
uid=$(compose -p "$project" -f "$workdir/compose.yaml" exec -T daemon id -u)
test "$uid" = 10001
compose -p "$project" -f "$workdir/compose.yaml" exec -T daemon test -d /shares
compose -p "$project" -f "$workdir/compose.yaml" down -v --remove-orphans >/dev/null

compose -p "$hub_project" -f "$workdir/compose.hub.yaml" up -d --pull never
hub_address=
hub_conf=
for _ in {1..30}; do
  hub_address=$(compose -p "$hub_project" -f "$workdir/compose.hub.yaml" port hub 8080 || true)
  if [[ -n $hub_address ]] &&
     hub_conf=$(curl --fail --silent --max-time 2 "http://$hub_address/sync.conf") &&
     grep -qF -- '"trackers":[]' <<<"$hub_conf"; then
    break
  fi
  sleep 1
done
grep -qF -- '"trackers":[]' <<<"$hub_conf"
curl --fail --silent --max-time 5 "http://$hub_address/link" | grep -qF -- '<html'
