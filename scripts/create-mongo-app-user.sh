#!/usr/bin/env bash
# Create or update the least-privilege MongoDB application user on an EXISTING volume
# (the init script only runs on an empty one). Idempotent and non-destructive: it never
# drops data. Reads MONGO_APP_* and the root credentials from .env via Compose.
#
#   scripts/create-mongo-app-user.sh
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
: "${MONGO_APP_USERNAME:?set MONGO_APP_USERNAME in .env}"
: "${MONGO_APP_PASSWORD:?set MONGO_APP_PASSWORD in .env}"
docker compose exec -T \
  -e MONGO_APP_USERNAME -e MONGO_APP_PASSWORD -e "MONGO_APP_DB=${MONGO_APP_DB:-soclite}" \
  mongo sh -c 'mongosh --quiet -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" \
    --authenticationDatabase admin' < docker/mongo/create-app-user.js
