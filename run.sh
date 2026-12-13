#!/usr/bin/env bash
# Build + jalankan semua benchmark + regenerate docs/02-hasil.md
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results

echo "== build Rust (bench + tls-server) =="
(cd rust && cargo build --release --quiet && cargo build --release --quiet --features tls --bin tls-server)

echo "== build Java =="
(cd java && javac -d out HybridPqBench.java)

echo "== benchmark Rust =="
./rust/target/release/hybrid-pq-bench 2>/dev/null > results/rust.jsonl

echo "== benchmark Java =="
java -cp java/out HybridPqBench 2>/dev/null > results/java.jsonl

echo "== ukuran sertifikat =="
bash scripts/cert-size.sh > /dev/null

echo "== render =="
python3 tools/render.py
