# Demo TLS hybrid

Bagian benchmark mengukur fungsi kripto satu per satu. Dokumen ini menunjukkan
hal yang sama di handshake TLS 1.3 sungguhan, dengan server rustls yang hanya
menawarkan grup X25519MLKEM768.

## Jalankan

```bash
./run.sh                    # build semua, termasuk tls-server
bash scripts/tls-demo.sh    # server dan client, lalu mati sendiri
```

Atau manual:

```bash
bash scripts/gen-cert.sh
./rust/target/release/tls-server certs/server.crt certs/server.key 127.0.0.1:8443 &
echo | openssl s_client -connect 127.0.0.1:8443 -groups X25519MLKEM768 -brief
```

## Keluaran

Client, OpenSSL 3.6.3:

```
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=localhost, O=hybrid-pq-bench
Signature type: ecdsa_secp256r1_sha256
Verification error: self-signed certificate
Negotiated TLS1.3 group: X25519MLKEM768
```

Server, rustls 0.23.49 dengan aws-lc-rs 1.20:

```
tls-server (hanya X25519MLKEM768) mendengarkan di https://127.0.0.1:8443
handshake: version=TLSv1_3 suite=TLS13_AES_256_GCM_SHA384 group=X25519MLKEM768 request_bytes=1
```

Ada dua hal yang perlu diperhatikan. Pertama, group yang dipakai X25519MLKEM768,
artinya pertukaran kuncinya hybrid. Kedua, signature type masih
ecdsa_secp256r1_sha256, artinya sertifikatnya belum post-quantum. Itu memang
kondisi TLS saat ini.

## Kalau client lama

Server hanya menawarkan satu grup, jadi client yang tidak mendukung hybrid akan
gagal dengan handshake failure. Untuk membandingkan, coba client dengan
`-groups X25519` dan handshake-nya akan ditolak.

## Catatan implementasi

- Baris `provider.kx_groups = vec![X25519MLKEM768]` di
  `rust/src/bin/tls-server.rs` mempersempit daftar grup. Provider default
  aws-lc-rs sebenarnya sudah menaruh grup ini di urutan pertama.
- Sertifikat dibuat lewat OpenSSL dengan kunci ECDSA P-256, karena rustls butuh
  kunci PKCS#8 dan belum menerima sertifikat ML-DSA.
- Server ini single-threaded dan tanpa ALPN, cukup untuk demonstrasi.
