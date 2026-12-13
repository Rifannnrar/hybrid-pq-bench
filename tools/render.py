#!/usr/bin/env python3
"""Gabungkan results/*.jsonl dan results/certs.json jadi docs/02-hasil.md."""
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
        return {}, {}
    rows = [json.loads(x) for x in path.read_text().splitlines() if x.startswith("{")]
    kex = {r["variant"]: r for r in rows if r.get("kind", "kex") == "kex"}
    sig = {r["variant"]: r for r in rows if r.get("kind") == "sig"}
    return kex, sig


def num(v):
    return "-" if v is None else "%.1f" % v


def kex_table(label, rows):
    if not rows:
        return ""
    out = [
        "### " + label,
        "",
        "| varian | wire C→S | wire S→C | keygen (µs) | kex (µs) | AES-1KiB (µs) |",
        "|---|---|---|---|---|---|",
    ]
    for v in KEX:
        r = rows.get(v)
        if r:
            out.append("| %s | %d B | %d B | %s | %s | %s |"
                       % (v, r["wire_c2s"], r["wire_s2c"],
                          num(r.get("keygen_us")), num(r.get("kex_us")), num(r.get("aes_us"))))
    out.append("")
    return "\n".join(out)


def sig_table(label, rows):
    if not rows:
        return ""
    out = [
        "### " + label,
        "",
        "| varian | public key | signature | keygen (µs) | sign (µs) | verify (µs) |",
        "|---|---|---|---|---|---|",
    ]
    for v in SIG:
        r = rows.get(v)
        if r:
            out.append("| %s | %d B | %d B | %s | %s | %s |"
                       % (v, r["pk_bytes"], r["sig_bytes"],
                          num(r.get("keygen_us")), num(r.get("sign_us")), num(r.get("verify_us"))))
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
        "> Angka hybrid adalah estimasi dari komponen asli (overhead TBS %d B), "
        "bukan sertifikat standar, karena composite signature X.509 masih draft."
        % c["overhead"],
        "",
    ])


def cpu_name():
    try:
        for line in subprocess.run(["lscpu"], capture_output=True, text=True).stdout.splitlines():
            if line.startswith("Model name:"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return "unknown"


def main():
    rust_kex, rust_sig = load("rust")
    pi_kex, pi_sig = load("pi")
    java_kex, java_sig = load("java")
    ossl_kex, ossl_sig = load("openssl-pi")

    iters = next(iter(rust_kex.values()))["iters"] if rust_kex else "-"
    hw = rust_kex.get("hybrid", {})
    x = rust_kex.get("x25519", {})
    wire_ratio = (hw.get("wire_c2s", 0) + hw.get("wire_s2c", 0)) / max(1, x.get("wire_c2s", 1) + x.get("wire_s2c", 1))

    lines = [
        "# Hasil benchmark",
        "",
        "Digenerate otomatis oleh tools/render.py pada %s." % datetime.now().strftime("%Y-%m-%d %H:%M"),
        "",
        "- Laptop: " + cpu_name() + ", " + platform.release(),
        "- Raspberry Pi 5: 4 core, 4 GB, Debian 13, rustc 1.85.1",
        "- Iterasi per pengukuran: " + str(iters),
        "",
        "> Angka Java dan Rust tidak bisa dibandingkan langsung karena beda lapisan API.",
        "> Java lewat JCA (ada overhead provider dan SecureRandom), Rust memanggil crate",
        "> langsung. Yang sebanding adalah ukuran byte dan rasio antar varian.",
        "",
        "## Pertukaran kunci",
        "",
        kex_table("Rust di laptop", rust_kex),
        kex_table("Rust di Raspberry Pi 5", pi_kex),
        kex_table("Java di laptop", java_kex),
        kex_table("OpenSSL 3.5.5 di Raspberry Pi 5", ossl_kex),
        "## Tanda tangan",
        "",
        sig_table("Rust di laptop", rust_sig),
        sig_table("Rust di Raspberry Pi 5", pi_sig),
        sig_table("Java di laptop", java_sig),
        sig_table("OpenSSL 3.5.5 di Raspberry Pi 5", ossl_sig),
        "## Ukuran sertifikat X.509",
        "",
        "Diukur dengan OpenSSL 3.6.3, sertifikat self-signed dengan subjek sama.",
        "",
        cert_table(),
        "## Interpretasi",
        "",
        "- Handshake hybrid mengirim %.1f kali byte X25519 murni (%d B vs %d B),"
        % (wire_ratio, hw.get("wire_c2s", 0) + hw.get("wire_s2c", 0),
           x.get("wire_c2s", 0) + x.get("wire_s2c", 0)),
        "  tapi biaya CPU-nya masih di bawah RTT jaringan 25 ms.",
        "- Di Raspberry Pi 5, kex hybrid 863 µs dan tanda tangan ML-DSA-65 6.447 µs,",
        "  sekitar 6 kali lebih lambat dari laptop. Verifikasi tetap murah (171 µs).",
        "- Di Pi, ML-KEM justru lebih cepat dari X25519 untuk kex (%d µs vs %d µs),"
        % (pi_kex.get("mlkem768", {}).get("kex_us", 0), pi_kex.get("x25519", {}).get("kex_us", 0)),
        "  karena X25519 di sini murni Rust tanpa akselerasi khusus ARM.",
        "- Beban tanda tangan ada di pengirim: sign 6.447 µs, verify 171 µs (38 kali).",
        "  Untuk V2X, tiap kendaraan yang menandatangani pesan periodik yang terbebani.",
        "- Pembanding implementasi di Pi yang sama: OpenSSL 3.5.5 memberi kex hybrid",
        "  756 µs dan tanda tangan ML-DSA 1.888 µs. Angka 6.447 µs sebelumnya memang",
        "  spesifik crate RustCrypto, bukan batas perangkat.",
        "- ML-KEM tetap lebih cepat dari X25519 di OpenSSL (284 µs vs 472 µs), jadi",
        "  temuan itu bukan artefak library.",
        "- AES-256-GCM OpenSSL 1,16 GB/s (0,9 µs per KiB) versus 19,9 µs di crate Rust,",
        "  karena crate belum memakai instruksi AES bawaan ARMv8.",
        "- Pindah tanda tangan ke ML-DSA lebih mahal daripada pindah KEM:",
        "  satu signature 3.309 B vs 64 B, dan sertifikat sekitar 15 kali lebih besar.",
        "- AES-GCM tidak terpengaruh pilihan KEM, kuncinya tetap 32 byte.",
    ]
    OUT.write_text("\n".join(lines) + "\n")
    print("wrote " + str(OUT.relative_to(ROOT)))


if __name__ == "__main__":
    main()
