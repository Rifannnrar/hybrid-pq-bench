# hybrid-pq-bench

Benchmark kecil untuk melihat harga migrasi post-quantum: berapa byte tambahan
di jaringan dan berapa mikrodetik tambahan di CPU. Isinya perbandingan
pertukaran kunci X25519 vs ML-KEM-768 vs hybrid, perbandingan tanda tangan
ECDSA P-256 vs ML-DSA-65, ukuran sertifikat X.509, dan server TLS 1.3 rustls
yang hanya menerima grup X25519MLKEM768.

Ditulis dua kali, Rust dan Java 25, supaya hasil ukuran byte bisa saling dicek.

## Hasil

Mesin: AMD Ryzen 3 5300U, 500 iterasi, Rust release build.

| pertukaran kunci | byte C ke S | byte S ke C | kex (us) |
|---|---|---|---|
| X25519 | 32 | 32 | 151 |
| ML-KEM-768 | 1184 | 1088 | 181 |
| hybrid | 1216 | 1120 | 323 |

| tanda tangan | public key | signature | sign (us) | verify (us) |
|---|---|---|---|---|
| ECDSA P-256 | 65 B | 64 B | 144 | 246 |
| ML-DSA-65 | 1952 B | 3309 B | 1103 | 80 |

| sertifikat X.509 (DER) | ukuran |
|---|---|
| ECDSA P-256 | 377 B |
| ML-DSA-65 | 5502 B |
| hybrid (estimasi) | 5665 B |

Tabel lengkap dan interpretasi ada di [docs/02-hasil.md](docs/02-hasil.md).

Ringkasnya: handshake hybrid mengirim 2336 byte (36 kali X25519) tapi CPU-nya
hanya nambah sekitar 170 us, jauh di bawah RTT jaringan. Yang jauh lebih mahal
adalah pindah tanda tangan ke ML-DSA, karena satu signature 3309 byte dan
sertifikatnya jadi sekitar 15 kali lebih besar.

Di Raspberry Pi 5 angkanya masih wajar: kex hybrid 863 us, tapi tanda tangan
ML-DSA-65 naik jadi 6.4 ms, sekitar 6 kali laptop. Verifikasinya tetap murah
(171 us), jadi beban terberat ada di sisi pengirim.

Angka itu ternyata spesifik crate RustCrypto. Dengan OpenSSL 3.5.5 di Pi yang
sama, kex hybrid 756 us dan tanda tangan ML-DSA 1.9 ms. Yang tetap sama di kedua
implementasi: ML-KEM lebih cepat daripada X25519 di perangkat ini (284 us vs
472 us di OpenSSL), dan AES di OpenSSL jauh lebih cepat (1.16 GB/s) karena
memakai instruksi AES bawaan ARMv8.

## Cara jalan

```bash
git clone git@github.com:Rifannnrar/hybrid-pq-bench.git
cd hybrid-pq-bench
./run.sh
```

`run.sh` build Rust dan Java, menjalankan semua benchmark, mengukur sertifikat,
lalu menulis ulang `docs/02-hasil.md`. Butuh Rust 1.85+, JDK 24+, OpenSSL 3.5+,
Python 3.

## Demo TLS

```bash
bash scripts/tls-demo.sh
```

Server rustls hanya menawarkan satu grup, X25519MLKEM768, lalu client OpenSSL
menyambung. Potongan keluarannya:

```
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
```

Dua baris terakhir menunjukkan kondisi TLS sekarang: pertukaran kuncinya sudah
post-quantum, sertifikatnya masih ECDSA. Penjelasan dan keluaran lengkap ada di
[docs/03-tls.md](docs/03-tls.md).

## Struktur

```
hybrid-pq-bench/
  rust/
    src/main.rs              benchmark KEM dan tanda tangan
    src/bin/tls-server.rs    server TLS 1.3, hanya X25519MLKEM768
  java/HybridPqBench.java    benchmark yang sama, JCA murni tanpa dependency
  scripts/
    cert-size.sh             ukur sertifikat asli pakai OpenSSL 3.6
    gen-cert.sh              sertifikat uji ECDSA untuk tls-server
    tls-demo.sh              jalankan server dan client sekaligus
    run-on-pi.sh             jalankan benchmark di Raspberry Pi
  tools/render.py            results/*.jsonl jadi docs/02-hasil.md
  docs/
    02-hasil.md              tabel hasil, digenerate
    03-tls.md                demo TLS dan keluaran asli
  run.sh
```

## Metodologi

- 50 iterasi pemanasan, 500 iterasi terukur, dilaporkan rata-rata.
- Rust memakai `std::hint::black_box` supaya operasi tidak dibuang compiler.
- Java memakai `System.nanoTime()`, nonce GCM dinaikkan tiap iterasi karena JCA
  menolak pemakaian ulang IV.
- `keygen_us` membuat key pair dua pihak, `kex_us` satu pertukaran penuh termasuk
  keygen, jadi angkanya kondisi terburuk bukan kondisi sesi berjalan.
- Ukuran public key Java diambil dari isi BIT STRING SPKI, bukan panjang DER,
  supaya setara dengan raw key di Rust.

## Batasan

- Bukan benchmark TLS penuh. `kex_us` tidak termasuk sertifikat, verifikasi,
  dan I/O jaringan.
- Angka Java dan Rust tidak bisa dibandingkan langsung karena beda lapisan API.
  Yang sebanding adalah ukuran byte dan rasio antar varian di satu bahasa.
- Sertifikat hybrid masih estimasi dari komponen asli, karena composite
  signature untuk X.509 baru sebatas draft IETF.
- Diukur di laptop dan Raspberry Pi 5. Bagian Java tidak dijalankan di Pi
  karena JDK-nya masih 21, sedangkan ML-KEM butuh JDK 24 ke atas.

## Status dan kelanjutan

Repo ini berhenti di tahap benchmark dan demo TLS. Hasilnya sudah lengkap untuk
laptop, Raspberry Pi 5, dan pembanding OpenSSL. Kalau nanti ada hasil baru,
bagian hasil akan diperbarui.

Sisanya terbuka untuk siapa saja yang mau melanjutkan:

- mengukur Rust dan OpenSSL dengan harness yang sama (C dengan libcrypto),
  karena sekarang cara pengukurannya masih berbeda
- menambah perbandingan di perangkat lain, misalnya OBU dengan CPU lebih lemah
- sertifikat composite setelah draft IETF-nya stabil

Cara lanjut: fork, buat branch, jalankan `./run.sh`, lalu kirim pull request.
Kalau angkanya berbeda di perangkatmu, itu justru berguna. Sertakan
`results/*.jsonl` dan spesifikasi perangkatnya supaya bisa dibandingkan.

## Referensi

- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- draft-ietf-tls-ecdhe-mlkem, grup X25519MLKEM768
- draft-ietf-lamps-pq-composite-sigs, tanda tangan hybrid
- JEP 496 (ML-KEM), JEP 497 (ML-DSA), JEP 478 (KDF)
- OpenSSH 9.9, algoritma mlkem768x25519-sha256
