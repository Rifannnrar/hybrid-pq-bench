# Hasil benchmark

Digenerate otomatis oleh tools/render.py pada 2026-12-13 14:56.

- Laptop: AMD Ryzen 3 5300U with Radeon Graphics, 7.1.5+kali-amd64
- Raspberry Pi 5: 4 core, 4 GB, Debian 13, rustc 1.85.1
- Iterasi per pengukuran: 500

> Angka Java dan Rust tidak bisa dibandingkan langsung karena beda lapisan API.
> Java lewat JCA (ada overhead provider dan SecureRandom), Rust memanggil crate
> langsung. Yang sebanding adalah ukuran byte dan rasio antar varian.

## Pertukaran kunci

### Rust di laptop

| varian | wire C→S | wire S→C | keygen (µs) | kex (µs) | AES-1KiB (µs) |
|---|---|---|---|---|---|
| x25519 | 32 B | 32 B | 37.1 | 154.4 | 2.1 |
| mlkem768 | 1184 B | 1088 B | 62.1 | 179.3 | 2.3 |
| hybrid | 1216 B | 1120 B | 79.9 | 330.1 | 2.3 |

### Rust di Raspberry Pi 5

| varian | wire C→S | wire S→C | keygen (µs) | kex (µs) | AES-1KiB (µs) |
|---|---|---|---|---|---|
| x25519 | 32 B | 32 B | 114.5 | 502.6 | 19.8 |
| mlkem768 | 1184 B | 1088 B | 93.3 | 265.9 | 19.8 |
| hybrid | 1216 B | 1120 B | 153.5 | 862.5 | 19.9 |

### Java di laptop

| varian | wire C→S | wire S→C | keygen (µs) | kex (µs) | AES-1KiB (µs) |
|---|---|---|---|---|---|
| x25519 | 32 B | 32 B | 440.2 | 887.8 | 45.8 |
| mlkem768 | 1184 B | 1088 B | 149.3 | 380.7 | 18.2 |
| hybrid | 1216 B | 1120 B | 261.4 | 828.5 | 18.0 |

### OpenSSL 3.5.5 di Raspberry Pi 5

| varian | wire C→S | wire S→C | keygen (µs) | kex (µs) | AES-1KiB (µs) |
|---|---|---|---|---|---|
| x25519 | 32 B | 32 B | 57.9 | 472.4 | 0.9 |
| mlkem768 | 1184 B | 1088 B | 97.5 | 283.8 | 0.9 |
| hybrid | 1216 B | 1120 B | 155.4 | 756.2 | 0.9 |

## Tanda tangan

### Rust di laptop

| varian | public key | signature | keygen (µs) | sign (µs) | verify (µs) |
|---|---|---|---|---|---|
| ecdsa-p256 | 65 B | 64 B | 124.4 | 143.7 | 246.1 |
| ml-dsa-65 | 1952 B | 3309 B | 323.3 | 1102.5 | 80.0 |

### Rust di Raspberry Pi 5

| varian | public key | signature | keygen (µs) | sign (µs) | verify (µs) |
|---|---|---|---|---|---|
| ecdsa-p256 | 65 B | 64 B | 340.4 | 408.6 | 673.4 |
| ml-dsa-65 | 1952 B | 3309 B | 631.1 | 6446.8 | 171.0 |

### Java di laptop

| varian | public key | signature | keygen (µs) | sign (µs) | verify (µs) |
|---|---|---|---|---|---|
| ecdsa-p256 | 65 B | 64 B | 417.1 | 306.0 | 846.4 |
| ml-dsa-65 | 1952 B | 3309 B | 476.1 | 783.5 | 223.7 |

### OpenSSL 3.5.5 di Raspberry Pi 5

| varian | public key | signature | keygen (µs) | sign (µs) | verify (µs) |
|---|---|---|---|---|---|
| ecdsa-p256 | 65 B | 64 B | - | 57.3 | 189.4 |
| ml-dsa-65 | 1952 B | 3309 B | 329.6 | 1887.9 | 335.6 |

## Ukuran sertifikat X.509

Diukur dengan OpenSSL 3.6.3, sertifikat self-signed dengan subjek sama.

| skema | sertifikat (DER) | public key (SPKI) | tanda tangan |
|---|---|---|---|
| ECDSA P-256 | 376 B | 91 B | 71 B |
| ML-DSA-65 | 5502 B | 1974 B | 3310 B |
| hybrid (estimasi) | 5664 B | 2065 B | 3381 B |

> Angka hybrid adalah estimasi dari komponen asli (overhead TBS 218 B), bukan sertifikat standar, karena composite signature X.509 masih draft.

## Interpretasi

- Handshake hybrid mengirim 36.5 kali byte X25519 murni (2336 B vs 64 B),
  tapi biaya CPU-nya masih di bawah RTT jaringan 25 ms.
- Di Raspberry Pi 5, kex hybrid 863 µs dan tanda tangan ML-DSA-65 6.447 µs,
  sekitar 6 kali lebih lambat dari laptop. Verifikasi tetap murah (171 µs).
- Di Pi, ML-KEM justru lebih cepat dari X25519 untuk kex (265 µs vs 502 µs),
  karena X25519 di sini murni Rust tanpa akselerasi khusus ARM.
- Beban tanda tangan ada di pengirim: sign 6.447 µs, verify 171 µs (38 kali).
  Untuk V2X, tiap kendaraan yang menandatangani pesan periodik yang terbebani.
- Pembanding implementasi di Pi yang sama: OpenSSL 3.5.5 memberi kex hybrid
  756 µs dan tanda tangan ML-DSA 1.888 µs. Angka 6.447 µs sebelumnya memang
  spesifik crate RustCrypto, bukan batas perangkat.
- ML-KEM tetap lebih cepat dari X25519 di OpenSSL (284 µs vs 472 µs), jadi
  temuan itu bukan artefak library.
- AES-256-GCM OpenSSL 1,16 GB/s (0,9 µs per KiB) versus 19,9 µs di crate Rust,
  karena crate belum memakai instruksi AES bawaan ARMv8.
- Pindah tanda tangan ke ML-DSA lebih mahal daripada pindah KEM:
  satu signature 3.309 B vs 64 B, dan sertifikat sekitar 15 kali lebih besar.
- AES-GCM tidak terpengaruh pilihan KEM, kuncinya tetap 32 byte.
