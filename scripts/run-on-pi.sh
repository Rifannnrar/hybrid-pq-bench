#!/usr/bin/env bash
# Jalankan benchmark di Raspberry Pi lewat SSH, lalu tarik hasilnya.
# Pemakaian: PI=user@host bash scripts/run-on-pi.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PI="${PI:?set PI=user@host dulu}"
DEST="${DEST:-hybrid-pq-bench}"

if ! ssh -o ConnectTimeout=6 -o NumberOfPasswordPrompts=1 "$PI" true 2>/dev/null; then
  echo "tidak bisa SSH ke $PI" >&2
  exit 1
fi

echo "== sinkronisasi ke $PI:~/$DEST =="
rsync -az --delete \
  --exclude 'rust/target' --exclude 'java/out' --exclude 'results' --exclude 'certs' \
  ./ "$PI:~/$DEST/"

echo "== build dan run di Pi =="
ssh "$PI" "bash -lc '
  set -e
  cd ~/$DEST/rust
  command -v cargo >/dev/null || { echo "cargo belum terpasang"; exit 2; }
  cargo build --release --bin hybrid-pq-bench
  ./target/release/hybrid-pq-bench
'" > results/pi.jsonl

cat results/pi.jsonl

if ssh "$PI" 'command -v java >/dev/null'; then
  echo "== Java di Pi =="
  ssh "$PI" "bash -lc 'cd ~/$DEST/java && javac -d out HybridPqBench.java && java -cp out HybridPqBench'" \
    > results/pi-java.jsonl 2>/dev/null || true
  cat results/pi-java.jsonl 2>/dev/null || true
else
  echo "java tidak ada di Pi, bagian Java dilewati"
fi
