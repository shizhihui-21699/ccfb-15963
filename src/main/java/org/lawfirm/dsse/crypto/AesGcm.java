package org.lawfirm.dsse.crypto;

import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** AES-256-GCM authenticated encryption with a 96-bit nonce and 128-bit tag. */
public final class AesGcm {

    public static final int NONCE_BYTES = 12;
    public static final int TAG_BITS = 128;

    private AesGcm() {
    }

    public static Sealed seal(byte[] key, byte[] plaintext, byte[] aad) {
        try {
            byte[] nonce = Bytes.random(NONCE_BYTES);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            if (aad != null && aad.length > 0) {
                c.updateAAD(aad);
            }
            return new Sealed(nonce, c.doFinal(plaintext));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM failure", e);
        }
    }

    public static byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            if (aad != null && aad.length > 0) {
                c.updateAAD(aad);
            }
            return c.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM authentication failed", e);
        }
    }

    public record Sealed(byte[] nonce, byte[] ciphertext) {
    }
}
