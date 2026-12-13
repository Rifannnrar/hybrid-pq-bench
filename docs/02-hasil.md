# Hasil benchmark

Digenerate otomatis oleh tools/render.py pada 2026-12-13 14:20.

- CPU: AMD Ryzen 3 5300U with Radeon Graphics
- Kernel: 7.1.5+kali-amd64
- Iterasi per pengukuran: 500

> Angka absolut Java dan Rust **tidak** apple-to-apple: Java lewat JCA
> (overhead provider + SecureRandom), Rust memanggil crate langsung.
> Yang bisa dibandingkan antar bahasa adalah **ukuran byte**; yang bermakna
> di dalam satu bahasa adalah **rasio** klasik vs PQ vs hybrid.

## Pertukaran kunci

### Rust

| varian | wire C→S | wire S→C | keygen (µs) | kex (µs) | AES-1KiB (µs) |
|---|---|---|---|---|---|
| x25519 | 32 B | 32 B | 37.1 | 154.4 | 2.1 |
| mlkem768 | 1184 B | 1088 B | 62.1 | 179.3 | 2.3 |
| hybrid | 1216 B | 1120 B | 79.9 | 330.1 | 2.3 |

### Java

| varian | wire C→S | wire S→C | keygen (µs) | kex (µs) | AES-1KiB (µs) |
|---|---|---|---|---|---|
| x25519 | 32 B | 32 B | 440.2 | 887.8 | 45.8 |
| mlkem768 | 1184 B | 1088 B | 149.3 | 380.7 | 18.2 |
| hybrid | 1216 B | 1120 B | 261.4 | 828.5 | 18.0 |

## Tanda tangan

### Rust

| varian | public key | signature | keygen (µs) | sign (µs) | verify (µs) |
|---|---|---|---|---|---|
| ecdsa-p256 | 65 B | 64 B | 124.4 | 143.7 | 246.1 |
| ml-dsa-65 | 1952 B | 3309 B | 323.3 | 1102.5 | 80.0 |

### Java

| varian | public key | signature | keygen (µs) | sign (µs) | verify (µs) |
|---|---|---|---|---|---|
| ecdsa-p256 | 65 B | 64 B | 417.1 | 306.0 | 846.4 |
| ml-dsa-65 | 1952 B | 3309 B | 476.1 | 783.5 | 223.7 |

## Ukuran sertifikat X.509 nyata

Diukur dengan OpenSSL 3.6.3 (sertifikat self-signed, subjek sama).

| skema | sertifikat (DER) | public key (SPKI) | tanda tangan |
|---|---|---|---|
| ECDSA P-256 | 376 B | 91 B | 71 B |
| ML-DSA-65 | 5502 B | 1974 B | 3310 B |
| hybrid (estimasi) | 5664 B | 2065 B | 3381 B |

> Angka hybrid adalah **estimasi** dari komponen nyata (overhead TBS 218 B), bukan sertifikat standar, karena composite signature X.509 masih draft.

## Interpretasi

- Handshake hybrid mengirim 36.5× byte dibanding X25519 murni (2336 B vs 64 B), tapi hanya menambah ratusan mikrodetik CPU.
- Biaya CPU PQ relatif kecil dibanding RTT jaringan: 25 ms RTT = 25.000 µs,
  sementara kex hybrid ±320 µs di Rust.
- Pindah tanda tangan ke ML-DSA jauh lebih mahal daripada pindah KEM:
  satu tanda tangan 3.309 B vs 64 B (ECDSA), dan sertifikat ±15× lebih besar.
- AES-GCM tidak terpengaruh pilihan KEM; kuncinya tetap 32 byte.
