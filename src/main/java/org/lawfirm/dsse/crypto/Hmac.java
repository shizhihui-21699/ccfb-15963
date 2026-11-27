package org.lawfirm.dsse.crypto;

import java.security.GeneralSecurityException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * HMAC-SHA256 primitives, with per-thread {@link Mac} reuse.
 *
 * <p>GCM tags, GGM leaves and label derivation call HMAC hundreds of times per indexed document.
 * Creating and initialising a fresh {@link Mac} each time dominates the cost, so each thread keeps
 * one and re-keys it; {@link Mac#init} with a new key is far cheaper than {@code getInstance}.
 */
public final class Hmac {

    private static final ThreadLocal<Mac> MAC = ThreadLocal.withInitial(() -> {
        try {
            return Mac.getInstance("HmacSHA256");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    });

    private Hmac() {
    }

    /** HMAC-SHA256 over the concatenation of {@code parts}. */
    public static byte[] mac(byte[] key, byte[]... parts) {
        Mac m = MAC.get();
        try {
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            for (byte[] p : parts) {
                m.update(p);
            }
            return m.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC failure", e);
        }
    }

    /** HMAC-SHA256 over {@code prefix || data}. */
    public static byte[] macPrefix(byte[] key, String prefix, byte[] data) {
        return mac(key, Bytes.utf8(prefix), data);
    }
}
