package com.legalvault.crypto;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.spec.KeySpec;

/** PBKDF2-HMAC-SHA256：只用于把律师口令派生成"保护本地私钥"的密钥。 */
public final class PasswordKdf {
    public static final int DEFAULT_ITERATIONS = 210_000;

    private PasswordKdf() {}

    public static byte[] derive(char[] password, byte[] salt, int iterations, int len) {
        try {
            KeySpec spec = new PBEKeySpec(password, salt, iterations, len * 8);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (Exception e) {
            throw new CryptoException("PBKDF2 失败", e);
        }
    }
}
