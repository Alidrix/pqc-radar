#!/usr/bin/env bash
# Essai réel du programme construit, sous Linux, macOS ou Windows (Git Bash) : la console démarre,
# répond et se sonde elle-même ; rapports, capture et audit fonctionnent.
# usage : tests/smoke.sh <chemin de pqc-radar> [port]
set -euo pipefail
BIN=$1
PORT=${2:-8443}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
BASE="https://127.0.0.1:$PORT"
ok() { echo "OK     $1"; }

"$BIN" --version
"$BIN" run --demo --listen "127.0.0.1:$PORT" --data "$WORK/demo" >"$WORK/console.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
for _ in $(seq 1 40); do
  curl --noproxy "*" -skf "$BASE/api/health" >/dev/null 2>&1 && break
  sleep 0.5
done
curl --noproxy "*" -skf "$BASE/api/health" >/dev/null || { cat "$WORK/console.log"; exit 1; }
ok "la console démarre"

TOKEN=$(tr -d '\r\n' <"$WORK/demo/console.token")
get() { curl --noproxy "*" -skf -H "Authorization: Bearer $TOKEN" "$BASE$1"; }
test "$(curl --noproxy "*" -sk -o /dev/null -w '%{http_code}' "$BASE/api/state")" = 401
ok "sans jeton : refusé"
sleep 2
get /api/state | grep -q '"demo":true'
get /api/report/direction >"$WORK/direction.html" && grep -q 'Priorit\|priorit' "$WORK/direction.html"
get /api/report/technique >"$WORK/technique.html" && grep -q 'NIS 2' "$WORK/technique.html"
get /api/cbom | grep -q 'CycloneDX'
ok "état, rapports et CBOM"

"$BIN" probe "127.0.0.1:$PORT" | tee "$WORK/probe.txt"
grep -q 'X25519MLKEM768' "$WORK/probe.txt"
ok "la sonde voit la console en hybride"

"$BIN" analyze "$ROOT/tests/fixtures/quic_grease.pcap" --out "$WORK/rapports" | grep -q 'quic.lab'
test -s "$WORK/rapports/cbom.json"
ok "analyse d'une capture"

printf 'KexAlgorithms curve25519-sha256\n' >"$WORK/sshd_config"
"$BIN" audit "$WORK/sshd_config" | tee "$WORK/audit.txt"
grep -qi 'mlkem' "$WORK/audit.txt"
ok "audit de configuration"
