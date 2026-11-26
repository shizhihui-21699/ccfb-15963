package com.legalvault.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** HMAC-SHA256 伪随机函数。所有标签、令牌、条目密钥都由它派生。 */
public final class Prf {
    private Prf() {}

    public static byte[] hmac(byte[] key, byte[]... parts) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            for (byte[] p : parts) mac.update(p);
            return mac.doFinal();
        } catch (Exception e) {
            throw new CryptoException("HMAC-SHA256 不可用", e);
        }
    }

    /** 输出截断到 len 字节（len <= 32）。 */
    public static byte[] of(byte[] key, int len, byte[]... parts) {
        if (len < 1 || len > 32) throw new IllegalArgumentException("len 必须位于 1..32");
        byte[] full = hmac(key, parts);
        if (len == 32) return full;
        byte[] out = new byte[len];
        System.arraycopy(full, 0, out, 0, len);
        return out;
    }
}
