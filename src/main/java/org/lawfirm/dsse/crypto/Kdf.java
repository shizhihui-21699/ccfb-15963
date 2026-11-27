package org.lawfirm.dsse.crypto;

import java.util.Arrays;

/**
 * Key derivation built on HMAC-SHA256.
 *
 * <p>All protocol keys are derived with a domain-separated PRF so that a key used for one purpose
 * can never be confused with a key for another:
 *
 * <pre>PRF(k, domain, parts...) = HMAC-SHA256(k, len(domain) || domain || 0x00 || Σ len(part) || part)</pre>
 */
public final class Kdf {

    public static final int KEY_BYTES = 32;

    private Kdf() {
    }

    public static byte[] prf(byte[] key, String domain, byte[]... parts) {
        byte[] d = Bytes.utf8(domain);
        byte[][] framed = new byte[parts.length + 1][];
        framed[0] = Bytes.concat(Bytes.u32(d.length), d);
        for (int i = 0; i < parts.length; i++) {
            framed[i + 1] = Bytes.concat(Bytes.u32(parts[i].length), parts[i]);
        }
        return Hmac.mac(key, framed);
    }

    /** HKDF-SHA256 (RFC 5869) extract-and-expand, used for key wrapping. */
    public static byte[] hkdf(byte[] salt, byte[] ikm, String info, int length) {
        return hkdf(salt, ikm, Bytes.utf8(info), length);
    }

    /** HKDF-SHA256 (RFC 5869) with raw {@code info} bytes. */
    public static byte[] hkdf(byte[] salt, byte[] ikm, byte[] infoBytes, int length) {
        if (length > 255 * 32) {
            throw new IllegalArgumentException("HKDF output too long");
        }
        byte[] prk = hmac(salt.length == 0 ? new byte[32] : salt, ikm);
        byte[] out = new byte[length];
        byte[] t = new byte[0];
        int off = 0;
        for (int i = 1; off < length; i++) {
            t = hmac(prk, Bytes.concat(t, infoBytes, new byte[]{(byte) i}));
            int n = Math.min(t.length, length - off);
            System.arraycopy(t, 0, out, off, n);
            off += n;
        }
        Arrays.fill(prk, (byte) 0);
        return out;
    }

    private static byte[] hmac(byte[] key, byte[] data) {
        return Hmac.mac(key, data);
    }
}
