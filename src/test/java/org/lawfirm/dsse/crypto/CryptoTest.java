package org.lawfirm.dsse.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class CryptoTest {

    @Test
    void hmacIsKeyedAndDeterministic() {
        byte[] k1 = Bytes.random(32);
        byte[] k2 = Bytes.random(32);
        byte[] m = Bytes.utf8("message");
        assertArrayEquals(Hmac.mac(k1, m), Hmac.mac(k1, m));
        assertFalse(java.util.Arrays.equals(Hmac.mac(k1, m), Hmac.mac(k2, m)));
    }

    @Test
    void prfSeparatesDomains() {
        byte[] k = Bytes.random(32);
        assertFalse(java.util.Arrays.equals(Kdf.prf(k, "a", Bytes.utf8("x")),
                Kdf.prf(k, "b", Bytes.utf8("x"))));
    }

    @Test
    void prfFramingPreventsConcatenationAmbiguity() {
        byte[] k = Bytes.random(32);
        // ("ab","c") and ("a","bc") must differ, or an attacker could shift field boundaries.
        assertFalse(java.util.Arrays.equals(Kdf.prf(k, "d", Bytes.utf8("ab"), Bytes.utf8("c")),
                Kdf.prf(k, "d", Bytes.utf8("a"), Bytes.utf8("bc"))));
    }

    @Test
    void hkdfMatchesRfc5869TestVector1() {
        // RFC 5869 Appendix A.1: IKM = 0x0b*22, salt = 0x000102...0c, info = 0xf0f1...f9.
        byte[] ikm = new byte[22];
        for (int i = 0; i < ikm.length; i++) {
            ikm[i] = (byte) 0x0b;
        }
        byte[] salt = Bytes.unhex("000102030405060708090a0b0c");
        byte[] info = Bytes.unhex("f0f1f2f3f4f5f6f7f8f9");
        byte[] okm = Kdf.hkdf(salt, ikm, info, 42);
        String expected = "3cb25f25faacd57a90434f64d0362f2a"
                + "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                + "34007208d5b887185865";
        assertEquals(expected, Bytes.hex(okm));
    }

    @Test
    void aesGcmRoundTripsAndDetectsTampering() {
        byte[] key = Bytes.random(32);
        byte[] aad = Bytes.utf8("aad");
        AesGcm.Sealed s = AesGcm.seal(key, Bytes.utf8("secret"), aad);
        assertArrayEquals(Bytes.utf8("secret"), AesGcm.open(key, s.nonce(), s.ciphertext(), aad));

        byte[] tampered = s.ciphertext().clone();
        tampered[0] ^= 1;
        assertThrows(RuntimeException.class, () -> AesGcm.open(key, s.nonce(), tampered, aad));
        assertThrows(RuntimeException.class,
                () -> AesGcm.open(key, s.nonce(), s.ciphertext(), Bytes.utf8("other")));
    }

    @Test
    void ggmLeafIsDeterministicAndDistinct() {
        byte[] root = Bytes.random(32);
        assertArrayEquals(Ggm.leaf(root, 7), Ggm.leaf(root, 7));
        assertFalse(java.util.Arrays.equals(Ggm.leaf(root, 7), Ggm.leaf(root, 8)));
        assertFalse(java.util.Arrays.equals(Ggm.leaf(root, 0), Ggm.leaf(Bytes.random(32), 0)));
    }

    @Test
    void ggmCoverPartitionsExactlyTheRange() {
        byte[] root = Bytes.random(32);
        for (long count : new long[]{1, 2, 3, 5, 8, 13, 100, 1000, 65537}) {
            List<Ggm.Node> cover = Ggm.cover(root, count);
            Set<Long> leaves = new HashSet<>();
            for (Ggm.Node n : cover) {
                Ggm.expand(n, (idx, key) -> {
                    assertTrue(leaves.add(idx), "cover must not overlap");
                    assertArrayEquals(Ggm.leaf(root, idx), key, "cover leaf must equal the direct leaf");
                });
            }
            assertEquals(count, leaves.size(), "cover must cover exactly [0,count)");
            assertEquals(0, leaves.stream().min(Long::compareTo).orElse(-1L));
            assertEquals(count - 1, leaves.stream().max(Long::compareTo).orElse(-1L));
        }
    }

    @Test
    void ggmCoverIsCompact() {
        byte[] root = Bytes.random(32);
        // A cover of [0, 2^k) is a single node; of [0, 2^k - 1) is at most k nodes.
        assertEquals(1, Ggm.cover(root, 1024).size());
        assertTrue(Ggm.cover(root, 1023).size() <= Ggm.DEPTH);
    }

    @Test
    void byteKeyEqualityAndOrdering() {
        ByteKey a = new ByteKey(new byte[]{0, 1});
        ByteKey b = new ByteKey(new byte[]{0, 1});
        ByteKey c = new ByteKey(new byte[]{(byte) 0x80});
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
        assertNotEquals(a, c);
        assertTrue(a.compareTo(c) < 0, "unsigned order: 0x80 sorts after 0x00");
    }
}
