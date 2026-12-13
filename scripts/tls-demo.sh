#!/usr/bin/env bash
# Demo: jalankan server rustls (hanya X25519MLKEM768), sambungkan openssl s_client.
set -euo pipefail
cd "$(dirname "$0")/.."
./scripts/gen-cert.sh
ADDR="${1:-127.0.0.1:8443}"

./rust/target/release/tls-server certs/server.crt certs/server.key "$ADDR" > /tmp/hybrid-tls-server.log 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT
sleep 1

echo "== client: openssl s_client -groups X25519MLKEM768 =="
echo | openssl s_client -connect "$ADDR" -groups X25519MLKEM768 -brief 2>&1 | head -12
echo
echo "== log server =="
cat /tmp/hybrid-tls-server.log
