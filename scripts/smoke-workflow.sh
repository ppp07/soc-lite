#!/usr/bin/env bash
# Full-stack smoke test of the Day 7 workflow, through the public (nginx) entrypoint:
#   ingest events -> detect -> acknowledge/assign/note an alert -> incident from alerts ->
#   assign, investigate, resolve, close -> verify the alert history is intact.
#
#   SMOKE_URL=http://127.0.0.1:8080 SMOKE_ADMIN=admin SMOKE_PASSWORD=... scripts/smoke-workflow.sh
#
# It creates throwaway users/keys/events in whatever database SMOKE_URL points at: use a
# disposable stack (docker compose -p soclite-smoke ...), never one holding real data.
# Needs: curl, jq.
set -euo pipefail
URL=${SMOKE_URL:?set SMOKE_URL, e.g. http://127.0.0.1:18080}
ADMIN=${SMOKE_ADMIN:?set SMOKE_ADMIN}
PASSWORD=${SMOKE_PASSWORD:?set SMOKE_PASSWORD}
API="$URL/api/v1"
# Private scratch space per run (never a fixed /tmp name): concurrent runs cannot clobber each
# other and a planted symlink at a predictable path cannot redirect our writes.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/soc-smoke.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
[ -z "${SMOKE_VERBOSE:-}" ] || echo "workdir: $WORK" >&2
SUFFIX=$(date +%s)
PW="Smoke-$SUFFIX-correct-horse"

step() { printf '\n== %s\n' "$*"; }
fail() { echo "SMOKE FAILED: $*" >&2; exit 1; }
need() { [ "$1" = "$2" ] || fail "$3 (expected '$2', got '$1')"; }

call() { # method path token [json] -> body on stdout, status via `status`
  local method=$1 path=$2 token=${3:-} body=${4:-}
  local args=(-sS -o "$WORK/out" -w '%{http_code}' -X "$method" "$API$path")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  [ -n "$body" ] && args+=(-H 'Content-Type: application/json' -d "$body")
  # Persisted to a file: `call` often runs in a pipeline/subshell, so a variable would be lost.
  curl "${args[@]}" >"$WORK/status"
  cat "$WORK/out"
}
status() { cat "$WORK/status"; }
login() { curl -sS -X POST "$API/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$1\",\"password\":\"$2\"}" | jq -r .access_token; }

step "health"
need "$(curl -sS -o /dev/null -w '%{http_code}' "$URL/api/v1/health")" 200 "health"

step "sign in as admin; create an analyst and a viewer"
ADMIN_T=$(login "$ADMIN" "$PASSWORD"); [ "$ADMIN_T" != null ] || fail "admin login"
for role in analyst viewer; do
  call POST /users "$ADMIN_T" "{\"email\":\"smoke-$role-$SUFFIX@example.com\",\"username\":\"smoke-$role-$SUFFIX\",\"password\":\"$PW\",\"role\":\"$role\"}" >/dev/null
  need "$(status)" 201 "create $role"
done
ANALYST_T=$(login "smoke-analyst-$SUFFIX" "$PW"); VIEWER_T=$(login "smoke-viewer-$SUFFIX" "$PW")
ANALYST_ID=$(call GET /auth/me "$ANALYST_T" | jq -r .id)

step "ingest a brute-force burst and run detection"
KEY=$(call POST /api-keys "$ADMIN_T" "{\"name\":\"smoke-$SUFFIX\"}" | jq -r .api_key)
EVENTS=$(python3 - <<PY
import json, datetime as d
now = d.datetime.now(d.timezone.utc)
ev = [{"timestamp": (now - d.timedelta(seconds=120 - i)).isoformat(), "category": "authentication",
       "action": "ssh_login", "outcome": "failure", "severity": "medium",
       "description": "Failed SSH login", "source_ip": "203.0.113.$(( SUFFIX % 200 + 1 ))",
       "source_app": "sshd", "metadata": {"username": "root"}, "fingerprint": "smoke-$SUFFIX-%d" % i}
      for i in range(25)]
print(json.dumps({"events": ev}))
PY
)
INGEST=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$API/ingest/events" \
  -H "X-API-Key: $KEY" -H 'Content-Type: application/json' -d "$EVENTS")
need "$INGEST" 201 "ingest"
RUN=$(call POST /detection/run "$ADMIN_T"); echo "$RUN" | jq -c '{alerts_created, alerts_updated}'
need "$(status)" 200 "detection run"

step "alert investigation"
ALERT=$(call GET "/alerts?status=new&limit=1" "$VIEWER_T" | jq -r '.items[0].id'); [ "$ALERT" != null ] || fail "no alert produced"
call POST "/alerts/$ALERT/acknowledge" "$VIEWER_T" >/dev/null; need "$(status)" 403 "viewer must not acknowledge"
call POST "/alerts/$ALERT/acknowledge" "$ANALYST_T" | jq -e '.status=="acknowledged"' >/dev/null || fail "ack"
call PUT "/alerts/$ALERT/assignee" "$ANALYST_T" "{\"assignee_id\":\"$ANALYST_ID\"}" | jq -e '.assignee.username' >/dev/null || fail "assign"
call POST "/alerts/$ALERT/notes" "$ANALYST_T" '{"text":"Smoke test note"}' >/dev/null; need "$(status)" 201 "note"
call GET "/alerts/$ALERT" "$VIEWER_T" | jq -e '(.evidence|length)>0' >/dev/null || fail "evidence missing"

step "incident lifecycle"
INC=$(call POST /incidents "$ANALYST_T" "{\"title\":\"Smoke incident $SUFFIX\",\"alert_ids\":[\"$ALERT\"]}")
need "$(status)" 201 "create incident"
IID=$(echo "$INC" | jq -r .id); echo "$INC" | jq -r .reference
call POST /incidents "$ANALYST_T" "{\"title\":\"Duplicate claim\",\"alert_ids\":[\"$ALERT\"]}" >/dev/null
need "$(status)" 409 "an alert may belong to one incident only"
call PUT "/incidents/$IID/assignee" "$ANALYST_T" "{\"assignee_id\":\"$ANALYST_ID\"}" >/dev/null; need "$(status)" 200 "assign incident"
call POST "/incidents/$IID/status" "$ANALYST_T" '{"status":"investigating"}' >/dev/null; need "$(status)" 200 "investigating"
call POST "/incidents/$IID/status" "$ANALYST_T" '{"status":"closed","note":"too early"}' >/dev/null; need "$(status)" 409 "cannot close unresolved"
call POST "/incidents/$IID/status" "$ANALYST_T" '{"status":"resolved"}' >/dev/null; need "$(status)" 422 "resolve needs details"
call POST "/incidents/$IID/status" "$ANALYST_T" '{"status":"resolved","resolution":{"type":"benign","summary":"Smoke test, nothing to fix"}}' >/dev/null; need "$(status)" 200 "resolve"
call POST "/incidents/$IID/status" "$ANALYST_T" '{"status":"closed","note":"Closed by smoke test"}' >/dev/null; need "$(status)" 200 "close"

step "alert is untouched by closing the incident; full history is readable"
call GET "/alerts/$ALERT" "$VIEWER_T" | jq -e '.status=="acknowledged" and .incident.id=="'"$IID"'"' >/dev/null || fail "alert changed"
call GET "/incidents/$IID/timeline" "$VIEWER_T" | jq -r '.items[].kind' | paste -sd, -
call GET "/alerts/$ALERT/history" "$VIEWER_T" | jq -r '.items[].kind' | paste -sd, -
call GET "/incidents/$IID" "$VIEWER_T" | jq -e 'tostring | test("password|hash|api_key|secret")|not' >/dev/null || fail "secret-looking field in response"
echo; echo "SMOKE OK"
