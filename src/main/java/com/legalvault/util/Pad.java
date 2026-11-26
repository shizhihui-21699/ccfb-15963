package com.legalvault.util;

import com.legalvault.crypto.Aead;
import com.legalvault.crypto.CryptoException;

/**
 * 定长填充：明文补零到容量桶后再加密，云端只能看到"桶大小"而非精确条数/长度。
 * 明文首 4 字节记录真实长度，解密后据此截断。
 */
public final class Pad {
    private Pad() {}

    /** 按给定桶集合向上取整填充并加密。 */
    public static byte[] seal(byte[] key, byte[] plaintext, byte[] aad, int[] buckets) {
        int need = plaintext.length + 4;
        int bucket = 0;
        for (int b : buckets) {
            if (b >= need) { bucket = b; break; }
        }
        if (bucket == 0) throw new IllegalArgumentException("载荷超出最大桶: " + need);
        return sealTo(key, plaintext, aad, bucket);
    }

    /** 填充到精确的明文桶大小（不含 nonce/tag）。 */
    public static byte[] sealTo(byte[] key, byte[] plaintext, byte[] aad, int plaintextBucket) {
        if (plaintext.length + 4 > plaintextBucket) throw new IllegalArgumentException("载荷超出填充桶");
        byte[] pt = new byte[plaintextBucket];
        java.nio.ByteBuffer.wrap(pt).putInt(plaintext.length);
        System.arraycopy(plaintext, 0, pt, 4, plaintext.length);
        return Aead.seal(key, pt, aad);
    }

    public static byte[] open(byte[] key, byte[] blob, byte[] aad) {
        byte[] pt = Aead.open(key, blob, aad);
        if (pt.length < 4) throw new CryptoException("填充格式非法");
        int len = java.nio.ByteBuffer.wrap(pt).getInt();
        if (len < 0 || len > pt.length - 4) throw new CryptoException("填充长度非法");
        byte[] out = new byte[len];
        System.arraycopy(pt, 4, out, 0, len);
        return out;
    }

    public static int ceilTo(int v, int unit) {
        return ((v + unit - 1) / unit) * unit;
    }
}
