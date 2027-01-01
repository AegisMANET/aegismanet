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
if "$@" open --print | grep -q setup=; then echo "the node still counts as new" >&2; exit 1; fi
echo "$address set up the node and signed in"
