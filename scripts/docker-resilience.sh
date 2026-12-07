#!/usr/bin/env bash
# Docker Compose resilience checks (Day 18). Run ONLY against a disposable compose project:
#
#   docker compose -p soclite-d18 --env-file /tmp/d18/env -f docker-compose.yml -f /tmp/d18/override.yml up -d --build --wait
#   (create an administrator with `python -m app.cli create-admin`)
#   D18_PROJECT=soclite-d18 D18_ENV=/tmp/d18/env D18_OVERRIDE=/tmp/d18/override.yml \
#   D18_URL=http://127.0.0.1:18080 D18_ADMIN=d18admin D18_PASSWORD=... scripts/docker-resilience.sh
#
# The override file must give the images their own tags, otherwise a build would retag the images
# of a stack you are running. The script restarts containers of THAT project only, never removes
# volumes or networks, and refuses a project name that does not start with `soclite-d18`.
# Needs: docker, curl, python3.
set -uo pipefail
P=${D18_PROJECT:?set D18_PROJECT (must start with soclite-d18)}
ENVF=${D18_ENV:?set D18_ENV}
OVR=${D18_OVERRIDE:?set D18_OVERRIDE}
URL=${D18_URL:?set D18_URL}
ADMIN=${D18_ADMIN:?set D18_ADMIN}
PASSWORD=${D18_PASSWORD:?set D18_PASSWORD}
case "$P" in soclite-d18*) ;; *) echo "refusing project '$P': name must start with soclite-d18" >&2; exit 2 ;; esac
cd "$(dirname "$0")/.."
dc() { docker compose -p "$P" --env-file "$ENVF" -f docker-compose.yml -f "$OVR" "$@"; }
WORK=$(mktemp -d "${TMPDIR:-/tmp}/d18-res.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  PASS  %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL  %s\n' "$*"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@" 2>/dev/null || true; }
wait_for() { # seconds cmd... -> 0 when the command succeeds within the time
  local n=$1; shift; local i=0
  while [ "$i" -lt "$n" ]; do "$@" >/dev/null 2>&1 && return 0; sleep 1; i=$((i+1)); done; return 1
}
healthy() { [ "$(code "$URL/health")" = 200 ]; }
login() {
  curl -s --max-time 10 -X POST "$URL/api/v1/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$ADMIN\",\"password\":\"$PASSWORD\"}" |
    python3 -c 'import sys,json; print(json.load(sys.stdin).get("access_token",""))' 2>/dev/null
}
api() { local m=$1 path=$2 tok=$3 body=${4:-}
  curl -s --max-time 10 -X "$m" "$URL/api/v1$path" -H "Authorization: Bearer $tok" \
    -H 'Content-Type: application/json' ${body:+-d "$body"}; }
cid() { dc ps -q "$1"; }

echo "== 1. baseline"
check "stack healthy through the public entrypoint" healthy
TOKEN=$(login); [ -n "$TOKEN" ] && ok "administrator can log in" || { bad "login"; exit 1; }
MARK="persist-$(date +%s)"
api POST /users "$TOKEN" "{\"username\":\"$MARK\",\"email\":\"$MARK@example.com\",\"password\":\"Persist-correct-horse-1\",\"role\":\"viewer\"}" >"$WORK/user"
grep -q "$MARK" "$WORK/user" && ok "marker user written to MongoDB" || bad "marker user not created: $(head -c 200 "$WORK/user")"

echo "== 2. backend restart"
dc restart backend >/dev/null 2>&1
check "backend healthy again after restart" wait_for 60 healthy
[ "$(code -H "Authorization: Bearer $TOKEN" "$URL/api/v1/users")" = 200 ] \
  && ok "access token still valid after backend restart (stateless JWT)" || bad "token rejected after restart"

echo "== 3. backend down: frontend stays up, API fails closed"
dc stop backend >/dev/null 2>&1
[ "$(code "$URL/")" = 200 ] && ok "SPA still served while the backend is down" || bad "SPA unavailable"
# The first request after the stop waits out nginx's 5 s connect timeout (504); later ones fail
# at once (502). The client must wait longer than that, or the check races the proxy.
c=$(code --max-time 20 "$URL/api/v1/users"); case "$c" in 502|503|504) ok "API returns $c (no hang, no stale data)";; *) bad "API returned '$c' with the backend down";; esac
dc start backend >/dev/null 2>&1
check "recovers when the backend returns" wait_for 60 healthy

echo "== 4. MongoDB restart: data persists, backend recovers without a restart"
BACKEND_BEFORE=$(docker inspect -f '{{.State.StartedAt}}' "$(cid backend)")
dc restart mongo >/dev/null 2>&1
check "backend healthy again after MongoDB restart" wait_for 90 healthy
BACKEND_AFTER=$(docker inspect -f '{{.State.StartedAt}}' "$(cid backend)")
[ "$BACKEND_BEFORE" = "$BACKEND_AFTER" ] && ok "backend recovered by itself (no container restart)" || bad "backend container was restarted"
TOKEN=$(login); api GET /users "$TOKEN" | grep -q "$MARK" && ok "marker user survived the MongoDB restart (volume persisted)" || bad "marker user lost"

echo "== 5. missing configuration fails fast, with no partial start"
grep -v '^SOC_JWT_SECRET=' "$ENVF" >"$WORK/env-nosecret"
if docker compose -p "$P-cfg" --env-file "$WORK/env-nosecret" -f docker-compose.yml -f "$OVR" config -q 2>"$WORK/err"; then
  bad "compose accepted a missing SOC_JWT_SECRET"; else grep -q SOC_JWT_SECRET "$WORK/err" && ok "compose refuses a missing SOC_JWT_SECRET" || bad "unexpected error: $(head -c 200 "$WORK/err")"; fi
grep -v '^MONGO_APP_PASSWORD=' "$ENVF" >"$WORK/env-nopw"
docker compose -p "$P-cfg" --env-file "$WORK/env-nopw" -f docker-compose.yml -f "$OVR" config -q 2>/dev/null \
  && bad "compose accepted a missing MongoDB password" || ok "compose refuses a missing MongoDB password"

echo "== 6. filesystem and privilege restrictions"
B=$(cid backend); F=$(cid frontend); M=$(cid mongo)
docker exec "$B" sh -c 'touch /app/x 2>/dev/null' && bad "backend root filesystem is writable" || ok "backend root filesystem is read-only"
docker exec "$B" sh -c 'touch /tmp/x' && ok "backend /tmp is writable (tmpfs)" || bad "backend /tmp is not writable"
docker exec "$F" sh -c 'touch /usr/share/nginx/html/x 2>/dev/null' && bad "frontend filesystem is writable" || ok "frontend filesystem is read-only"
[ "$(docker exec "$B" id -u)" != 0 ] && ok "backend runs as non-root" || bad "backend runs as root"
[ "$(docker exec "$F" id -u)" != 0 ] && ok "frontend runs as non-root" || bad "frontend runs as root"
for c in "$B" "$F"; do
  [ "$(docker inspect -f '{{len .HostConfig.CapAdd}}/{{.HostConfig.CapDrop}}' "$c")" = "0/[ALL]" ] || bad "$c capabilities not dropped"
done; ok "backend and frontend drop all capabilities"
docker inspect -f '{{.HostConfig.SecurityOpt}}' "$B" | grep -q no-new-privileges && ok "backend: no-new-privileges" || bad "backend lacks no-new-privileges"
docker exec "$B" sh -c 'grep -q "^CapEff:.*0000000000000000" /proc/self/status' && ok "backend effective capabilities are empty" || bad "backend has effective capabilities"

echo "== 7. network isolation"
docker exec "$B" python -c "
import socket,sys
try: socket.create_connection(('1.1.1.1',53),timeout=3); sys.exit(1)
except OSError: sys.exit(0)" && ok "backend has no route to the internet" || bad "backend reached 1.1.1.1"
docker exec "$F" sh -c 'nc -z -w2 mongo 27017' 2>/dev/null && bad "frontend can reach MongoDB" || ok "frontend cannot reach MongoDB"
[ -z "$(docker port "$M" 2>/dev/null)" ] && ok "MongoDB publishes no host port" || bad "MongoDB is published"
[ -z "$(docker port "$B" 2>/dev/null)" ] && ok "backend publishes no host port" || bad "backend is published"
docker port "$F" | grep -q '^8080/tcp -> 127.0.0.1:' && ok "frontend is published on loopback only" || bad "frontend publish address is not loopback"

echo "== 8. response headers on the API path"
curl -s -D- -o /dev/null -H "Authorization: Bearer $TOKEN" "$URL/api/v1/users" >"$WORK/h"
grep -qi '^cache-control: no-store' "$WORK/h" && ok "API responses are Cache-Control: no-store" || bad "no no-store on the API"
grep -qi '^x-content-type-options: nosniff' "$WORK/h" && ok "API responses carry nosniff" || bad "no nosniff on the API"
[ "$(grep -ci '^cache-control' "$WORK/h")" = 1 ] && ok "exactly one Cache-Control header" || bad "duplicate Cache-Control"

printf '\nresult: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
