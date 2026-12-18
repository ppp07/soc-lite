#!/usr/bin/env bash
# Run the browser tests against the REAL backend and a THROWAWAY MongoDB.
#
#   scripts/test-mongo.sh up            # once; prints TEST_MONGODB_URI
#   TEST_MONGODB_URI=mongodb://127.0.0.1:27018 scripts/e2e-real-backend.sh [playwright args]
#
# Starts scripts/e2e-backend.py (seeds disposable accounts with random passwords into a
# uniquely named database, dropped on exit), then runs `playwright test --project=real-backend`.
# Never touches the Compose stack. Credentials live only in a 0600 temp file, never printed.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
: "${TEST_MONGODB_URI:?set TEST_MONGODB_URI to the throwaway MongoDB (scripts/test-mongo.sh up)}"
WEB_PORT=${E2E_WEB_PORT:-5174}
API_PORT=${E2E_API_PORT:-8100}
# Template with X's: portable (GNU mktemp rejects `-t name` without them).
CREDS=$(mktemp "${TMPDIR:-/tmp}/soclite-e2e-creds.XXXXXX")
chmod 600 "$CREDS"
export E2E_CREDENTIALS_FILE=$CREDS E2E_WEB_ORIGIN="http://localhost:${WEB_PORT}" E2E_API_PORT=$API_PORT

"$ROOT/backend/.venv/bin/python" "$ROOT/scripts/e2e-backend.py" &
BACKEND=$!
cleanup() { kill "$BACKEND" 2>/dev/null || true; wait "$BACKEND" 2>/dev/null || true; rm -f "$CREDS"; }
trap cleanup EXIT
for _ in $(seq 1 40); do
  curl -fs "http://127.0.0.1:${API_PORT}/health" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -fs "http://127.0.0.1:${API_PORT}/health" >/dev/null || { echo "backend did not become healthy" >&2; exit 1; }

cd "$ROOT/frontend"
E2E_WEB_PORT=$WEB_PORT E2E_API_TARGET="http://127.0.0.1:${API_PORT}" \
  npx playwright test --project=real-backend "$@"
