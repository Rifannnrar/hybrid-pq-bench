//! Benchmark X25519, ML-KEM-768, dan hybrid (gabungan keduanya lewat HKDF).
//! Juga membandingkan tanda tangan ECDSA P-256 dengan ML-DSA-65.
//! Output JSON satu baris per varian, tabel ringkas ke stderr.

use std::time::Instant;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use ml_dsa::signature::{Signer, Verifier};
use ml_dsa::{KeyGen, MlDsa65};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use p256::ecdsa::{SigningKey, VerifyingKey};
use rand_core::OsRng;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const ITERS: usize = 500;
const WARMUP: usize = 20;
const PAYLOAD_LEN: usize = 1024;

struct SigRow {
    variant: &'static str,
    keygen_us: f64,
    sign_us: f64,
    verify_us: f64,
    pk_bytes: usize,
    sig_bytes: usize,
}

struct Row {
    variant: &'static str,
    wire_c2s: usize,
    wire_s2c: usize,
    keygen_us: f64,
    kex_us: f64,
    aes_us: f64,
}

fn mean_p50_p99(samples: &[f64]) -> (f64, f64, f64) {
    let mut v = samples.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = v.iter().sum::<f64>() / v.len() as f64;
    let p50 = v[v.len() / 2];
    let p99 = v[(v.len() as f64 * 0.99) as usize - 1];
    (mean, p50, p99)
}

fn bench<F: FnMut()>(mut f: F) -> (f64, f64, f64) {
    for _ in 0..WARMUP {
        f();
    }
    let mut samples = Vec::with_capacity(ITERS);
    for _ in 0..ITERS {
        let t = Instant::now();
        f();
        samples.push(t.elapsed().as_secs_f64() * 1e6);
    }
    mean_p50_p99(&samples)
}

/// HKDF-SHA256: gabungkan beberapa shared secret jadi satu kunci 32 byte.
/// Inilah inti "hybrid": keamanan = min(keamanan klasik, keamanan PQ).
fn combine(secrets: &[&[u8]], info: &[u8]) -> [u8; 32] {
    let mut ikm = Vec::new();
    for s in secrets {
        ikm.extend_from_slice(s);
    }
    let hk = Hkdf::<Sha256>::new(Some(b"hybrid-pq-demo-salt"), &ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm).expect("hkdf expand");
    okm
}

fn aes_seal(key: &[u8; 32]) -> usize {
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    let nonce_bytes = [0x42u8; 12];
    let payload = vec![0xABu8; PAYLOAD_LEN];
    let out = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), payload.as_ref())
        .unwrap();
    out.len()
}

fn run_x25519() -> Row {
    let (kg, _, _) = bench(|| {
        let a = StaticSecret::random_from_rng(OsRng);
        let b = StaticSecret::random_from_rng(OsRng);
        std::hint::black_box(PublicKey::from(&a));
        std::hint::black_box(PublicKey::from(&b));
    });

    let mut derived = [0u8; 32];
    let (kex, _, _) = bench(|| {
        let a = StaticSecret::random_from_rng(OsRng);
        let b = StaticSecret::random_from_rng(OsRng);
        let a_pub = PublicKey::from(&a);
        let b_pub = PublicKey::from(&b);
        let s1 = a.diffie_hellman(&b_pub);
        let s2 = b.diffie_hellman(&a_pub);
        assert_eq!(s1.as_bytes(), s2.as_bytes());
        derived = combine(&[s1.as_bytes()], b"x25519");
    });

    let (aes, _, _) = bench(|| {
        aes_seal(&derived);
    });

    Row {
        variant: "x25519",
        wire_c2s: 32,
        wire_s2c: 32,
        keygen_us: kg,
        kex_us: kex,
        aes_us: aes,
    }
}

fn run_mlkem768() -> Row {
    let (kg, _, _) = bench(|| {
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        std::hint::black_box(dk.as_bytes().len());
        std::hint::black_box(ek.as_bytes().len());
    });

    let mut derived = [0u8; 32];
    let mut wire = (0usize, 0usize);
    let (kex, _, _) = bench(|| {
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let (ct, k_client) = ek.encapsulate(&mut OsRng).unwrap();
        let k_server = dk.decapsulate(&ct).unwrap();
        assert_eq!(k_client.as_slice(), k_server.as_slice());
        wire = (ek.as_bytes().len(), ct.len());
        derived = combine(&[k_client.as_slice()], b"mlkem768");
    });

    let (aes, _, _) = bench(|| {
        aes_seal(&derived);
    });

    Row {
        variant: "mlkem768",
        wire_c2s: wire.0,
        wire_s2c: wire.1,
        keygen_us: kg,
        kex_us: kex,
        aes_us: aes,
    }
}

fn run_hybrid() -> Row {
    let (kg, _, _) = bench(|| {
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let a = StaticSecret::random_from_rng(OsRng);
        std::hint::black_box(dk.as_bytes().len());
        std::hint::black_box(ek.as_bytes().len());
        std::hint::black_box(PublicKey::from(&a));
    });

    let mut derived = [0u8; 32];
    let mut wire = (0usize, 0usize);
    let (kex, _, _) = bench(|| {
        // Klasik
        let a = StaticSecret::random_from_rng(OsRng);
        let b = StaticSecret::random_from_rng(OsRng);
        let a_pub = PublicKey::from(&a);
        let b_pub = PublicKey::from(&b);
        let ecdh = a.diffie_hellman(&b_pub);
        assert_eq!(ecdh.as_bytes(), b.diffie_hellman(&a_pub).as_bytes());

        // PQ
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let (ct, k_client) = ek.encapsulate(&mut OsRng).unwrap();
        let k_server = dk.decapsulate(&ct).unwrap();
        assert_eq!(k_client.as_slice(), k_server.as_slice());

        // Gabung: kalau salah satu algoritma jebol, yang lain masih melindungi
        derived = combine(&[ecdh.as_bytes(), k_client.as_slice()], b"hybrid-x25519-mlkem768");
        wire = (32 + ek.as_bytes().len(), 32 + ct.len());
    });

    let (aes, _, _) = bench(|| {
        aes_seal(&derived);
    });

    Row {
        variant: "hybrid",
        wire_c2s: wire.0,
        wire_s2c: wire.1,
        keygen_us: kg,
        kex_us: kex,
        aes_us: aes,
    }
}


const MSG: &[u8] = b"telemetry frame 0xCAFE: speed=41 lat=-7.28 lon=112.79";

fn run_ecdsa_p256() -> SigRow {
    let (keygen, _, _) = bench(|| {
        let sk = SigningKey::random(&mut OsRng);
        std::hint::black_box(VerifyingKey::from(&sk));
    });

    let sk = SigningKey::random(&mut OsRng);
    let vk = VerifyingKey::from(&sk);

    let (sign, _, _) = bench(|| {
        let s: p256::ecdsa::Signature = sk.sign(MSG);
        std::hint::black_box(s);
    });

    let sig: p256::ecdsa::Signature = sk.sign(MSG);
    let (verify, _, _) = bench(|| {
        vk.verify(MSG, &sig).expect("verify");
    });

    SigRow {
        variant: "ecdsa-p256",
        keygen_us: keygen,
        sign_us: sign,
        verify_us: verify,
        pk_bytes: vk.to_encoded_point(false).as_bytes().len(),
        sig_bytes: sig.to_bytes().len(),
    }
}

fn run_ml_dsa_65() -> SigRow {
    let (keygen, _, _) = bench(|| {
        let kp = MlDsa65::key_gen(&mut OsRng);
        std::hint::black_box(kp.verifying_key().encode().len());
    });

    let kp = MlDsa65::key_gen(&mut OsRng);
    let sk = kp.signing_key();
    let vk = kp.verifying_key();

    let (sign, _, _) = bench(|| {
        let s = sk.sign(MSG);
        std::hint::black_box(s);
    });

    let sig = sk.sign(MSG);
    let (verify, _, _) = bench(|| {
        vk.verify(MSG, &sig).expect("verify");
    });

    SigRow {
        variant: "ml-dsa-65",
        keygen_us: keygen,
        sign_us: sign,
        verify_us: verify,
        pk_bytes: vk.encode().len(),
        sig_bytes: sig.encode().len(),
    }
}

fn main() {
    let rows = [run_x25519(), run_mlkem768(), run_hybrid()];

    for r in &rows {
        println!(
            "{{\"impl\":\"rust\",\"variant\":\"{}\",\"iters\":{},\"wire_c2s\":{},\"wire_s2c\":{},\"keygen_us\":{:.2},\"kex_us\":{:.2},\"aes_us\":{:.2}}}",
            r.variant, ITERS, r.wire_c2s, r.wire_s2c, r.keygen_us, r.kex_us, r.aes_us
        );
    }

    let sigs = [run_ecdsa_p256(), run_ml_dsa_65()];
    for r in &sigs {
        println!(
            "{{\"impl\":\"rust\",\"kind\":\"sig\",\"variant\":\"{}\",\"iters\":{},\"keygen_us\":{:.2},\"sign_us\":{:.2},\"verify_us\":{:.2},\"pk_bytes\":{},\"sig_bytes\":{}}}",
            r.variant, ITERS, r.keygen_us, r.sign_us, r.verify_us, r.pk_bytes, r.sig_bytes
        );
    }

    eprintln!();
    eprintln!("| varian | wire C→S | wire S→C | keygen (µs) | kex (µs) | AES-1KiB (µs) |");
    eprintln!("|---|---|---|---|---|---|");
    for r in &rows {
        eprintln!(
            "| {} | {} B | {} B | {:.1} | {:.1} | {:.1} |",
            r.variant, r.wire_c2s, r.wire_s2c, r.keygen_us, r.kex_us, r.aes_us
        );
    }

    eprintln!();
    eprintln!("| varian | pk | signature | keygen (µs) | sign (µs) | verify (µs) |");
    eprintln!("|---|---|---|---|---|---|");
    for r in &sigs {
        eprintln!(
            "| {} | {} B | {} B | {:.1} | {:.1} | {:.1} |",
            r.variant, r.pk_bytes, r.sig_bytes, r.keygen_us, r.sign_us, r.verify_us
        );
    }
}
