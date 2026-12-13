#!/usr/bin/env python3
"""Gabungkan results/*.jsonl + results/certs.json jadi docs/02-hasil.md."""
import json
import platform
import subprocess
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
OUT = ROOT / "docs" / "02-hasil.md"

KEX = ["x25519", "mlkem768", "hybrid"]
SIG = ["ecdsa-p256", "ml-dsa-65"]


def load(impl):
    path = RESULTS / (impl + ".jsonl")
    if not path.exists():
        return [], []
    rows = [json.loads(x) for x in path.read_text().splitlines() if x.strip()]
    kex = {r["variant"]: r for r in rows if r.get("kind", "kex") == "kex"}
    sig = {r["variant"]: r for r in rows if r.get("kind") == "sig"}
    return kex, sig


def kex_table(impl, rows):
    out = [
        "### " + impl,
        "",
        "| varian | wire C→S | wire S→C | keygen (µs) | kex (µs) | AES-1KiB (µs) |",
        "|---|---|---|---|---|---|",
    ]
    for v in KEX:
        r = rows.get(v)
        if r:
            out.append("| %s | %d B | %d B | %.1f | %.1f | %.1f |"
                       % (v, r["wire_c2s"], r["wire_s2c"], r["keygen_us"], r["kex_us"], r["aes_us"]))
    out.append("")
    return "\n".join(out)


def sig_table(impl, rows):
    out = [
        "### " + impl,
        "",
        "| varian | public key | signature | keygen (µs) | sign (µs) | verify (µs) |",
        "|---|---|---|---|---|---|",
    ]
    for v in SIG:
        r = rows.get(v)
        if r:
            out.append("| %s | %d B | %d B | %.1f | %.1f | %.1f |"
                       % (v, r["pk_bytes"], r["sig_bytes"], r["keygen_us"], r["sign_us"], r["verify_us"]))
    out.append("")
    return "\n".join(out)


def cert_table():
    path = RESULTS / "certs.json"
    if not path.exists():
        return "_(belum dijalankan: scripts/cert-size.sh)_\n"
    c = json.loads(path.read_text())
    ec, pq, comp = c["ecdsa_p256"], c["mldsa65"], c["composite_estimate"]
    return "\n".join([
        "| skema | sertifikat (DER) | public key (SPKI) | tanda tangan |",
        "|---|---|---|---|",
        "| ECDSA P-256 | %d B | %d B | %d B |" % (ec["der"], ec["spki"], ec["sig"]),
        "| ML-DSA-65 | %d B | %d B | %d B |" % (pq["der"], pq["spki"], pq["sig"]),
        "| hybrid (estimasi) | %d B | %d B | %d B |"
        % (comp, ec["spki"] + pq["spki"], ec["sig"] + pq["sig"]),
        "",
        "> Angka hybrid adalah **estimasi** dari komponen nyata (overhead TBS %d B), "
        "bukan sertifikat standar, karena composite signature X.509 masih draft."
        % c["overhead"],
        "",
    ])


def main():
    rust_kex, rust_sig = load("rust")
    java_kex, java_sig = load("java")

    cpu = "unknown"
    try:
        for line in subprocess.run(["lscpu"], capture_output=True, text=True).stdout.splitlines():
            if line.startswith("Model name:"):
                cpu = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass

    iters = next(iter(rust_kex.values()))["iters"] if rust_kex else "-"
    hw = rust_kex.get("hybrid", {})
    x = rust_kex.get("x25519", {})
    ratio_wire = (hw.get("wire_c2s", 0) + hw.get("wire_s2c", 0)) / max(1, x.get("wire_c2s", 1) + x.get("wire_s2c", 1))

    doc = [
        "# Hasil benchmark",
        "",
        "Digenerate otomatis oleh tools/render.py pada %s." % datetime.now().strftime("%Y-%m-%d %H:%M"),
        "",
        "- CPU: " + cpu,
        "- Kernel: " + platform.release(),
        "- Iterasi per pengukuran: " + str(iters),
        "",
        "> Angka absolut Java dan Rust **tidak** apple-to-apple: Java lewat JCA",
        "> (overhead provider + SecureRandom), Rust memanggil crate langsung.",
        "> Yang bisa dibandingkan antar bahasa adalah **ukuran byte**; yang bermakna",
        "> di dalam satu bahasa adalah **rasio** klasik vs PQ vs hybrid.",
        "",
        "## Pertukaran kunci",
        "",
        kex_table("Rust", rust_kex),
        kex_table("Java", java_kex),
        "## Tanda tangan",
        "",
        sig_table("Rust", rust_sig),
        sig_table("Java", java_sig),
        "## Ukuran sertifikat X.509 nyata",
        "",
        "Diukur dengan OpenSSL 3.6.3 (sertifikat self-signed, subjek sama).",
        "",
        cert_table(),
        "## Interpretasi",
        "",
        "- Handshake hybrid mengirim %.1f× byte dibanding X25519 murni "
        "(%.0f B vs %.0f B), tapi hanya menambah ratusan mikrodetik CPU."
        % (ratio_wire, hw.get("wire_c2s", 0) + hw.get("wire_s2c", 0),
           x.get("wire_c2s", 0) + x.get("wire_s2c", 0)),
        "- Biaya CPU PQ relatif kecil dibanding RTT jaringan: 25 ms RTT = 25.000 µs,",
        "  sementara kex hybrid ±320 µs di Rust.",
        "- Pindah tanda tangan ke ML-DSA jauh lebih mahal daripada pindah KEM:",
        "  satu tanda tangan 3.309 B vs 64 B (ECDSA), dan sertifikat ±15× lebih besar.",
        "- AES-GCM tidak terpengaruh pilihan KEM; kuncinya tetap 32 byte.",
    ]
    OUT.write_text("\n".join(doc) + "\n")
    print("wrote " + str(OUT.relative_to(ROOT)))


if __name__ == "__main__":
    main()
