package com.legalvault.crypto;

/** HKDF-SHA256（RFC 5869）：从群组根密钥派生互不相关的子密钥。 */
public final class Hkdf {
    private Hkdf() {}

    public static byte[] extract(byte[] salt, byte[] ikm) {
        return Prf.hmac(salt.length == 0 ? new byte[32] : salt, ikm);
    }

    public static byte[] expand(byte[] prk, byte[] info, int len) {
        if (len < 1 || len > 255 * 32) throw new IllegalArgumentException("非法输出长度");
        byte[] out = new byte[len];
        byte[] prev = new byte[0];
        int off = 0;
        for (int i = 1; off < len; i++) {
            byte[] block = Prf.hmac(prk, prev, info, new byte[] {(byte) i});
            int take = Math.min(block.length, len - off);
            System.arraycopy(block, 0, out, off, take);
            off += take;
            prev = block;
        }
        return out;
    }

    public static byte[] derive(byte[] ikm, byte[] salt, byte[] info, int len) {
        return expand(extract(salt, ikm), info, len);
    }

    public static byte[] derive(byte[] ikm, String info, int len) {
        return derive(ikm, new byte[0], Bytes.utf8(info), len);
    }
}
