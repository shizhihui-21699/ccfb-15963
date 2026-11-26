package com.legalvault.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-256-GCM 认证加密。输出布局：nonce(12) || ciphertext || tag(16)。
 * <p>每个条目使用唯一派生密钥，因此随机 nonce 不存在重用风险；
 * AAD 绑定存储标签，防止云端把条目在标签之间搬移（重定位攻击）。
 */
public final class Aead {
    public static final int NONCE_LEN = 12;
    public static final int TAG_BITS = 128;

    private Aead() {}

    public static byte[] seal(byte[] key, byte[] plaintext, byte[] aad) {
        requireKey(key);
        try {
            byte[] nonce = Bytes.random(NONCE_LEN);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            if (aad != null && aad.length > 0) c.updateAAD(aad);
            byte[] ct = c.doFinal(plaintext);
            return Bytes.concat(nonce, ct);
        } catch (Exception e) {
            throw new CryptoException("加密失败", e);
        }
    }

    public static byte[] open(byte[] key, byte[] blob, byte[] aad) {
        requireKey(key);
        if (blob == null || blob.length < NONCE_LEN + 16) throw new CryptoException("密文长度非法");
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(TAG_BITS, blob, 0, NONCE_LEN));
            if (aad != null && aad.length > 0) c.updateAAD(aad);
            return c.doFinal(blob, NONCE_LEN, blob.length - NONCE_LEN);
        } catch (Exception e) {
            throw new CryptoException("解密或完整性校验失败", e);
        }
    }

    private static void requireKey(byte[] key) {
        if (key == null || key.length != 32) throw new IllegalArgumentException("AES-256 需要 32 字节密钥");
    }
}
