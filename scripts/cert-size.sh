#!/usr/bin/env bash
# Ukur ukuran sertifikat X.509 NYATA: ECDSA P-256 vs ML-DSA-65 (OpenSSL 3.6),
# lalu estimasi sertifikat hybrid (composite) dari komponennya.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p results
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$TMP/ec.key" -out "$TMP/ec.crt" -days 1 -nodes -subj "/CN=bench" 2>/dev/null
openssl req -x509 -newkey ml-dsa-65 \
  -keyout "$TMP/pq.key" -out "$TMP/pq.crt" -days 1 -nodes -subj "/CN=bench" 2>/dev/null
openssl x509 -in "$TMP/ec.crt" -outform DER -out "$TMP/ec.der"
openssl x509 -in "$TMP/pq.crt" -outform DER -out "$TMP/pq.der"

python3 - "$TMP" > results/certs.json <<'PY'
import json, subprocess, sys

tmp = sys.argv[1]

def spki_len(name):
    pem = subprocess.run(["openssl", "x509", "-in", f"{tmp}/{name}.crt", "-noout", "-pubkey"],
                         capture_output=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"],
                         input=pem, capture_output=True).stdout
    return len(der)

def sig_len(name):
    out = subprocess.run(["openssl", "asn1parse", "-inform", "DER", "-in", f"{tmp}/{name}.der"],
                         capture_output=True, text=True).stdout
    best = None  # tanda tangan = BIT STRING dengan offset paling akhir
    for line in out.splitlines():
        if "BIT STRING" in line:
            off = int(line.split(":")[0])
            length = int(line.rsplit("l=", 1)[1].split()[0])
            if best is None or off > best[0]:
                best = (off, length)
    if best is None:
        raise SystemExit("BIT STRING tidak ditemukan")
    return best[1]

def der_len(name):
    with open(f"{tmp}/{name}.der", "rb") as f:
        return len(f.read())

ec = {"der": der_len("ec"), "spki": spki_len("ec"), "sig": sig_len("ec")}
pq = {"der": der_len("pq"), "spki": spki_len("pq"), "sig": sig_len("pq")}

# Overhead struktur TBS (version, serial, issuer, validity, subject, extensions)
overhead = pq["der"] - pq["spki"] - pq["sig"]
composite = overhead + (ec["spki"] + pq["spki"]) + (ec["sig"] + pq["sig"])

print(json.dumps({
    "ecdsa_p256": ec,
    "mldsa65": pq,
    "composite_estimate": composite,
    "overhead": overhead,
}, indent=2))
PY

cat results/certs.json
