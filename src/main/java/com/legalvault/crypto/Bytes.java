package com.legalvault.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

/** 字节工具：定长编码、常量时间比较、随机数、零化。 */
public final class Bytes {
    private static final SecureRandom RNG = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private Bytes() {}

    public static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    public static String str(byte[] b) {
        return new String(b, StandardCharsets.UTF_8);
    }

    public static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }

    public static byte[] u16(int v) {
        return new byte[] {(byte) (v >>> 8), (byte) v};
    }

    public static byte[] u32(int v) {
        return ByteBuffer.allocate(4).putInt(v).array();
    }

    public static byte[] u64(long v) {
        return ByteBuffer.allocate(8).putLong(v).array();
    }

    public static int readU16(byte[] b, int off) {
        return ((b[off] & 0xff) << 8) | (b[off + 1] & 0xff);
    }

    public static int readU32(byte[] b, int off) {
        return ByteBuffer.wrap(b, off, 4).getInt();
    }

    public static String hex(byte[] b) {
        return HEX.formatHex(b);
    }

    public static byte[] unhex(String h) {
        return HEX.parseHex(h);
    }

    /** 常量时间比较，避免通过比较耗时推断标签命中情况。 */
    public static boolean ctEquals(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    public static void wipe(byte[] b) {
        if (b != null) Arrays.fill(b, (byte) 0);
    }

    public static byte[] copy(byte[] b) {
        return b == null ? null : b.clone();
    }

    public static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    public static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) md.update(p);
            return md.digest();
        } catch (Exception e) {
            throw new CryptoException("SHA-256 不可用", e);
        }
    }

    /** 长度前缀编码，用于把多个字段无歧义地拼成待签名/待哈希的消息。 */
    public static byte[] lp(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += 4 + p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            ByteBuffer.wrap(out, o, 4).putInt(p.length);
            o += 4;
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }

    public static byte[] lp(String... parts) {
        byte[][] bs = new byte[parts.length][];
        for (int i = 0; i < parts.length; i++) bs[i] = utf8(parts[i]);
        return lp(bs);
    }
}
