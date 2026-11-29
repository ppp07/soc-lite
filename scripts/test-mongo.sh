#!/usr/bin/env bash
# Start/stop a throwaway MongoDB for backend integration tests.
#
#   scripts/test-mongo.sh up     # prints the TEST_MONGODB_URI to export
#   scripts/test-mongo.sh down
#
# Separate from the Compose stack. Bound to 127.0.0.1 only, no auth, no volume: its data is
# disposable. Never point this at anything holding real data.
set -euo pipefail
NAME=soc-lite-test-mongo
PORT=${TEST_MONGO_PORT:-27018}
case "${1:-}" in
  up)
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:27017" --tmpfs /data/db mongo:8 >/dev/null
    for _ in $(seq 1 30); do
      docker exec "$NAME" mongosh --quiet --eval 'db.adminCommand("ping").ok' >/dev/null 2>&1 && break
      sleep 1
    done
    echo "export TEST_MONGODB_URI=mongodb://127.0.0.1:${PORT}"
    ;;
  down) docker rm -f "$NAME" >/dev/null ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
