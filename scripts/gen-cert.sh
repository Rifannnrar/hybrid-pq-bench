#!/usr/bin/env bash
# Buat sertifikat uji (ECDSA P-256) untuk server TLS lokal.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p certs
if [[ -f certs/server.crt && -f certs/server.key ]]; then
  echo "certs/server.crt sudah ada, dilewati"
  exit 0
fi
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout certs/server.key -out certs/server.crt \
  -days 30 -nodes -subj "/CN=localhost/O=hybrid-pq-bench" 2>/dev/null
echo "dibuat: certs/server.crt certs/server.key"
