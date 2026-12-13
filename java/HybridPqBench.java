import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

/**
 * Versi Java dari benchmark yang sama, memakai API JDK 25:
 * KeyAgreement (X25519), KEM (ML-KEM), KDF (HKDF), Signature (ML-DSA).
 * Output JSON per baris ke stdout, tabel ringkas ke stderr.
 */
public class HybridPqBench {

    static final int ITERS = 500;
    static final int WARMUP = 50;
    static final int PAYLOAD_LEN = 1024;

    record Row(String variant, int wireC2S, int wireS2C, double keygenUs, double kexUs, double aesUs) {}

    record SigRow(String variant, double keygenUs, double signUs, double verifyUs, int pkBytes, int sigBytes) {}

    static final byte[] MSG = "telemetry frame 0xCAFE: speed=41 lat=-7.28 lon=112.79".getBytes();

    interface Op { void run() throws Exception; }

    static double bench(Op op) throws Exception {
        for (int i = 0; i < WARMUP; i++) op.run();
        long[] samples = new long[ITERS];
        for (int i = 0; i < ITERS; i++) {
            long t = System.nanoTime();
            op.run();
            samples[i] = System.nanoTime() - t;
        }
        Arrays.sort(samples);
        long sum = 0;
        for (long s : samples) sum += s;
        return sum / (double) ITERS / 1000.0; // mikrodetik
    }

    /** HKDF-SHA256: gabungkan shared secret klasik + PQ jadi satu kunci 32 byte. */
    static byte[] combine(byte[]... secrets) throws Exception {
        KDF kdf = KDF.getInstance("HKDF-SHA256");
        HKDFParameterSpec.Builder b = HKDFParameterSpec.ofExtract();
        for (byte[] s : secrets) b = b.addIKM(s);
        HKDFParameterSpec spec = b.addSalt("hybrid-pq-demo-salt".getBytes())
                                  .thenExpand("hybrid".getBytes(), 32);
        SecretKey k = kdf.deriveKey("AES", spec);
        return k.getEncoded();
    }

    static int aesSeal(byte[] key, Cipher cipher, int counter) throws Exception {
        // Nonce harus unik per enkripsi; di sini dipakai counter 32-bit.
        byte[] nonce = new byte[12];
        nonce[8] = (byte) (counter >>> 24);
        nonce[9] = (byte) (counter >>> 16);
        nonce[10] = (byte) (counter >>> 8);
        nonce[11] = (byte) counter;
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        return cipher.doFinal(new byte[PAYLOAD_LEN]).length;
    }

    // --- helper ASN.1 kecil: ambil panjang isi BIT STRING dari SPKI ---
    static int lenAt(byte[] b, int p) {
        int l = b[p + 1] & 0xFF;
        if ((l & 0x80) == 0) return l;
        int n = l & 0x7F, v = 0;
        for (int k = 0; k < n; k++) v = (v << 8) | (b[p + 2 + k] & 0xFF);
        return v;
    }

    static int headerLen(byte[] b, int p) {
        int l = b[p + 1] & 0xFF;
        return 2 + ((l & 0x80) == 0 ? 0 : (l & 0x7F));
    }

    /** Ukuran kunci publik "mentah" (tanpa header X.509) agar setara dengan Rust. */
    static int rawPublicKeyLen(byte[] spki) {
        int p = headerLen(spki, 0);                    // masuk SEQUENCE luar
        p += headerLen(spki, p) + lenAt(spki, p);      // lewati AlgorithmIdentifier
        return lenAt(spki, p) - 1;                     // BIT STRING minus byte unused-bits
    }

    static Row runX25519() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("X25519");

        double kg = bench(() -> {
            KeyPair a = g.generateKeyPair();
            KeyPair b = g.generateKeyPair();
            if (a.getPublic().getEncoded().length == 0 || b.getPublic().getEncoded().length == 0) throw new IllegalStateException();
        });

        byte[][] derived = new byte[1][];
        double kex = bench(() -> {
            KeyPair a = g.generateKeyPair();
            KeyPair b = g.generateKeyPair();
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(a.getPrivate());
            ka.doPhase(b.getPublic(), true);
            byte[] s1 = ka.generateSecret();
            KeyAgreement kb = KeyAgreement.getInstance("X25519");
            kb.init(b.getPrivate());
            kb.doPhase(a.getPublic(), true);
            byte[] s2 = kb.generateSecret();
            if (!Arrays.equals(s1, s2)) throw new IllegalStateException("ECDH mismatch");
            derived[0] = combine(s1);
        });

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        int[] ctr = {0};
        double aes = bench(() -> aesSeal(derived[0], c, ctr[0]++));

        return new Row("x25519", 32, 32, kg, kex, aes);
    }

    static Row runMlKem() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM");
        KEM kem = KEM.getInstance("ML-KEM");

        double kg = bench(() -> {
            KeyPair kp = g.generateKeyPair();
            if (kp.getPublic().getEncoded().length == 0) throw new IllegalStateException();
        });

        byte[][] derived = new byte[1][];
        int[] wire = new int[2];
        double kex = bench(() -> {
            KeyPair kp = g.generateKeyPair();
            KEM.Encapsulator enc = kem.newEncapsulator(kp.getPublic());
            KEM.Encapsulated e = enc.encapsulate();
            KEM.Decapsulator dec = kem.newDecapsulator(kp.getPrivate());
            SecretKey k2 = dec.decapsulate(e.encapsulation());
            if (!Arrays.equals(e.key().getEncoded(), k2.getEncoded())) throw new IllegalStateException("ML-KEM mismatch");
            wire[0] = rawPublicKeyLen(kp.getPublic().getEncoded());
            wire[1] = e.encapsulation().length;
            derived[0] = combine(e.key().getEncoded());
        });

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        int[] ctr = {0};
        double aes = bench(() -> aesSeal(derived[0], c, ctr[0]++));

        return new Row("mlkem768", wire[0], wire[1], kg, kex, aes);
    }

    static Row runHybrid() throws Exception {
        KeyPairGenerator gx = KeyPairGenerator.getInstance("X25519");
        KeyPairGenerator gk = KeyPairGenerator.getInstance("ML-KEM");
        KEM kem = KEM.getInstance("ML-KEM");

        double kg = bench(() -> {
            KeyPair a = gx.generateKeyPair();
            KeyPair kp = gk.generateKeyPair();
            if (a.getPublic().getEncoded().length == 0 || kp.getPublic().getEncoded().length == 0) throw new IllegalStateException();
        });

        byte[][] derived = new byte[1][];
        int[] wire = new int[2];
        double kex = bench(() -> {
            KeyPair a = gx.generateKeyPair();
            KeyPair b = gx.generateKeyPair();
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(a.getPrivate());
            ka.doPhase(b.getPublic(), true);
            byte[] ecdh = ka.generateSecret();

            KeyPair kp = gk.generateKeyPair();
            KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
            SecretKey pq = kem.newDecapsulator(kp.getPrivate()).decapsulate(e.encapsulation());
            if (!Arrays.equals(e.key().getEncoded(), pq.getEncoded())) throw new IllegalStateException("ML-KEM mismatch");

            wire[0] = 32 + rawPublicKeyLen(kp.getPublic().getEncoded());
            wire[1] = 32 + e.encapsulation().length;
            derived[0] = combine(ecdh, e.key().getEncoded());
        });

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        int[] ctr = {0};
        double aes = bench(() -> aesSeal(derived[0], c, ctr[0]++));

        return new Row("hybrid", wire[0], wire[1], kg, kex, aes);
    }


    static SigRow runEcdsaP256() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        Signature sig = Signature.getInstance("SHA256withECDSAinP1363Format");

        double keygen = bench(() -> {
            KeyPair kp = g.generateKeyPair();
            if (kp.getPublic().getEncoded().length == 0) throw new IllegalStateException();
        });

        KeyPair kp = g.generateKeyPair();
        double sign = bench(() -> {
            sig.initSign(kp.getPrivate());
            sig.update(MSG);
            if (sig.sign().length == 0) throw new IllegalStateException();
        });

        sig.initSign(kp.getPrivate());
        sig.update(MSG);
        byte[] s = sig.sign();

        double verify = bench(() -> {
            sig.initVerify(kp.getPublic());
            sig.update(MSG);
            if (!sig.verify(s)) throw new IllegalStateException("verify");
        });

        return new SigRow("ecdsa-p256", keygen, sign, verify,
                rawPublicKeyLen(kp.getPublic().getEncoded()), s.length);
    }

    static SigRow runMlDsa65() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-DSA-65");
        Signature sig = Signature.getInstance("ML-DSA-65");

        double keygen = bench(() -> {
            KeyPair kp = g.generateKeyPair();
            if (kp.getPublic().getEncoded().length == 0) throw new IllegalStateException();
        });

        KeyPair kp = g.generateKeyPair();
        double sign = bench(() -> {
            sig.initSign(kp.getPrivate());
            sig.update(MSG);
            if (sig.sign().length == 0) throw new IllegalStateException();
        });

        sig.initSign(kp.getPrivate());
        sig.update(MSG);
        byte[] s = sig.sign();

        double verify = bench(() -> {
            sig.initVerify(kp.getPublic());
            sig.update(MSG);
            if (!sig.verify(s)) throw new IllegalStateException("verify");
        });

        return new SigRow("ml-dsa-65", keygen, sign, verify,
                rawPublicKeyLen(kp.getPublic().getEncoded()), s.length);
    }

    public static void main(String[] args) throws Exception {
        Row[] rows = { runX25519(), runMlKem(), runHybrid() };

        for (Row r : rows) {
            System.out.printf(
                "{\"impl\":\"java\",\"variant\":\"%s\",\"iters\":%d,\"wire_c2s\":%d,\"wire_s2c\":%d,\"keygen_us\":%.2f,\"kex_us\":%.2f,\"aes_us\":%.2f}%n",
                r.variant(), ITERS, r.wireC2S(), r.wireS2C(), r.keygenUs(), r.kexUs(), r.aesUs());
        }

        System.err.println();
        System.err.println("| varian | wire C→S | wire S→C | keygen (µs) | kex (µs) | AES-1KiB (µs) |");
        System.err.println("|---|---|---|---|---|---|");
        for (Row r : rows) {
            System.err.printf("| %s | %d B | %d B | %.1f | %.1f | %.1f |%n",
                r.variant(), r.wireC2S(), r.wireS2C(), r.keygenUs(), r.kexUs(), r.aesUs());
        }

        SigRow[] sigs = { runEcdsaP256(), runMlDsa65() };
        for (SigRow r : sigs) {
            System.out.printf(
                "{\"impl\":\"java\",\"kind\":\"sig\",\"variant\":\"%s\",\"iters\":%d,\"keygen_us\":%.2f,\"sign_us\":%.2f,\"verify_us\":%.2f,\"pk_bytes\":%d,\"sig_bytes\":%d}%n",
                r.variant(), ITERS, r.keygenUs(), r.signUs(), r.verifyUs(), r.pkBytes(), r.sigBytes());
        }

        System.err.println();
        System.err.println("| varian | pk | signature | keygen (µs) | sign (µs) | verify (µs) |");
        System.err.println("|---|---|---|---|---|---|");
        for (SigRow r : sigs) {
            System.err.printf("| %s | %d B | %d B | %.1f | %.1f | %.1f |%n",
                r.variant(), r.pkBytes(), r.sigBytes(), r.keygenUs(), r.signUs(), r.verifyUs());
        }
    }
}
