#!/usr/bin/env bash
# Sets up the node that an installer just started, as its owner would in the browser, and
# checks that they can sign in and that a code works only once. For CI: it changes the
# node installed on this computer.
#
# Usage: test-first-run.sh <am-node command, with sudo if needed>
set -euo pipefail

url="$("$@" open --print | grep -o 'http://[^ ]*' | head -1)"
base="${url%%/#*}"
code="${url##*#setup=}"
[[ "$code" =~ ^[0-9a-f]{48}$ ]] || { echo "no code in the address" >&2; exit 1; }
body="{\"code\":\"$code\",\"node_name\":\"CI node\",\"full_name\":\"Ci Tester\",\"name\":\"ci.tester\",\"password\":\"correct horse\"}"
post() { curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "$2" "$base/api/v1/$1"; }

[[ "$(post setup "${body/$code/0000}")" == 401 ]] || { echo "a wrong code was accepted" >&2; exit 1; }
answer="$(curl -sS --fail-with-body -H 'Content-Type: application/json' -d "$body" "$base/api/v1/setup")"
address="$(grep -o '"address":"[^"]*"' <<< "$answer" | cut -d'"' -f4)"
[[ "$address" == ci.tester-*@user.aegis.mesh ]] || { echo "unexpected answer" >&2; exit 1; }
[[ "$(post setup "$body")" == 409 ]] || { echo "the code worked twice" >&2; exit 1; }
[[ "$(post persons/sign-in "{\"name\":\"$address\",\"password\":\"correct horse\"}")" == 200 ]] \
  || { echo "the owner cannot sign in" >&2; exit 1; }
# The local network is on by default, so its driver must be able to start as the service.
token="$(curl -sS --fail-with-body -H 'Content-Type: application/json' \
  -d "{\"name\":\"$address\",\"password\":\"correct horse\"}" "$base/api/v1/persons/sign-in" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
curl -sS --fail-with-body -H "Authorization: Bearer $token" "$base/api/v1/drivers" \
  | python3 -c '
import json, sys
drivers = json.load(sys.stdin)["instances"]
for d in drivers:
    print(json.dumps(d)[:300])
assert any(d["name"] == "lan" and d["status"]["state"] == "running" for d in drivers), "lan is not running"
'
if "$@" open --print | grep -q setup=; then echo "the node still counts as new" >&2; exit 1; fi
echo "$address set up the node and signed in"
