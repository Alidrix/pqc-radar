#!/bin/sh
# Essai de bout en bout sur le laboratoire : trafic réel, capture sur le pont, contrôle de
# l'inventaire. usage : lab/e2e.sh [--no-build]
set -eu
cd "$(dirname "$0")/.."
BUILD=--build
[ "${1:-}" = "--no-build" ] && BUILD=--no-build
docker compose down -v --remove-orphans >/dev/null 2>&1 || true
docker compose up -d $BUILD
sleep 5
docker compose --profile test run --rm client
sleep 1
docker compose --profile test run --rm --no-deps client
sleep 3
TOKEN=$(docker compose exec -T capteur cat /data/console.token)
STATE=$(mktemp)
trap 'rm -f "$STATE"' EXIT
curl -sfk -H "Authorization: Bearer $TOKEN" https://127.0.0.1:8443/api/state -o "$STATE"
python3 lab/check.py "$STATE"
