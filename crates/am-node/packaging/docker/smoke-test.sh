#!/usr/bin/env bash
# Check a built am-node image: smoke-test.sh IMAGE [PLATFORM]
#
# Needs curl and jq. Starts a node the way compose.yaml does and checks that the
# management UI answers, that the backbone driver runs, that the node stops cleanly, and that the node key survives replacing the container.
set -euo pipefail

image="$1"
[ $# -lt 2 ] || [ "$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$image")" = "$2" ]

name="am-node-smoke-$$"
trap 'docker rm -f "$name" > /dev/null 2>&1 || true; docker volume rm -f "$name" > /dev/null' EXIT
flags=(-v "$name:/var/lib/aegismanet" --read-only --cap-drop ALL --security-opt no-new-privileges)

fail() {
  echo "smoke test: $1" >&2
  docker logs "$name" >&2 || true
  exit 1
}

start() {
  docker run -d --name "$name" "${flags[@]}" -p 127.0.0.1::8470 "$image" > /dev/null
  local addr
  addr="$(docker port "$name" 8470/tcp)"
  for _ in $(seq 30); do
    if curl -fsS -o /dev/null "http://$addr/" 2> /dev/null; then return; fi
    sleep 1
  done
  fail "the management UI does not answer"
}

key() { docker exec "$name" am-node peer-info | grep '^node key'; }

docker run --rm "$image" --version
docker run --rm "${flags[@]}" "$image" init "Smoke test"
start
password="$(docker exec "$name" am-node token | sed -n 's/^password  *//p')"
[ -n "$password" ] || fail "no admin sign-in"
api="http://$(docker port "$name" 8470/tcp)/api/v1"
token="$(jq -n --arg p "$password" '{name: "admin", password: $p}' \
  | curl -fsS -H 'content-type: application/json' -d @- "$api/persons/sign-in" | jq -r .token)"
driver="$(curl -fsS -H "authorization: Bearer $token" "$api/drivers" \
  | jq -r '.instances[] | select(.kind == "backbone") | .status.state')"
[ "$driver" = running ] || fail "the backbone driver is '$driver'"
first="$(key)"
docker stop "$name" > /dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" = 0 ] || fail "did not stop cleanly"
docker rm "$name" > /dev/null
start
[ "$(key)" = "$first" ] || fail "the node key changed with the container"
echo "smoke test passed"
