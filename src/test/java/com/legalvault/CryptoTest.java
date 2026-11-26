package com.legalvault;

import com.legalvault.crypto.*;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/** 密码学原语的单元测试。 */
class CryptoTest {

    @Test
    void aeadRoundTripAndTamperDetection() {
        byte[] key = Bytes.random(32);
        byte[] aad = Bytes.utf8("ctx");
        byte[] ct = Aead.seal(key, Bytes.utf8("机密内容"), aad);
        assertArrayEquals(Bytes.utf8("机密内容"), Aead.open(key, ct, aad));

        // 篡改任意一位都应失败
        byte[] bad = ct.clone();
        bad[bad.length - 1] ^= 1;
        assertThrows(CryptoException.class, () -> Aead.open(key, bad, aad));
        // 错误 AAD 应失败（防搬移）
        assertThrows(CryptoException.class, () -> Aead.open(key, ct, Bytes.utf8("other")));
        // 错误密钥应失败
        assertThrows(CryptoException.class, () -> Aead.open(Bytes.random(32), ct, aad));
    }

    @Test
    void hkdfSeparatesDomains() {
        byte[] ikm = Bytes.random(32);
        byte[] a = Hkdf.derive(ikm, "ctx-a", 32);
        byte[] b = Hkdf.derive(ikm, "ctx-b", 32);
        assertFalse(Arrays.equals(a, b), "不同域分隔必须得到不同密钥");
        assertArrayEquals(a, Hkdf.derive(ikm, "ctx-a", 32), "同输入必须可复现");
    }

    @Test
    void keyWrapRoundTripAndContextBinding() {
        KeyPair recipient = KeyWrap.generate();
        byte[] gk = Bytes.random(32);
        byte[] ctx = Bytes.utf8("gid|epoch0|member");
        KeyWrap.Envelope env = KeyWrap.wrap(recipient.getPublic(), gk, ctx);
        assertArrayEquals(gk, KeyWrap.unwrap(recipient.getPrivate(), env, ctx));
        assertThrows(CryptoException.class,
                () -> KeyWrap.unwrap(recipient.getPrivate(), env, Bytes.utf8("other-ctx")));

        // 错误的私钥无法解开
        KeyPair other = KeyWrap.generate();
        assertThrows(CryptoException.class, () -> KeyWrap.unwrap(other.getPrivate(), env, ctx));
    }

    @Test
    void ed25519SignVerify() {
        KeyPair kp = Signatures.generate();
        byte[] msg = Bytes.utf8("请求载荷");
        byte[] sig = Signatures.sign(kp.getPrivate(), msg);
        assertTrue(Signatures.verify(kp.getPublic(), msg, sig));
        assertFalse(Signatures.verify(kp.getPublic(), Bytes.utf8("篡改"), sig));
    }

    @Test
    void constantTimeEquals() {
        byte[] a = Bytes.random(16);
        assertTrue(Bytes.ctEquals(a, a.clone()));
        byte[] b = a.clone();
        b[0] ^= 1;
        assertFalse(Bytes.ctEquals(a, b));
    }

    @Test
    void codecRejectsTruncation() {
        var c = new com.legalvault.util.Codec().str("abc").i32(7);
        byte[] b = c.toBytes();
        var r = com.legalvault.util.Codec.reader(b);
        assertEquals("abc", r.str());
        assertEquals(7, r.i32());
        assertFalse(r.hasMore());

        var bad = com.legalvault.util.Codec.reader(new byte[] {0, 0, 0, 99});
        assertThrows(IllegalArgumentException.class, bad::bytes);
    }
}
