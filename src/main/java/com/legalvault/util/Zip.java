package com.legalvault.util;

import java.io.ByteArrayOutputStream;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/**
 * Deflate 压缩。用于文书正文与元数据在加密<b>之前</b>压缩，
 * 减少定长填充造成的空间浪费（法律文书压缩率通常 3-5 倍）。
 * <p>压缩发生在客户端，云端看到的仍是密文，不泄漏任何结构信息。
 */
public final class Zip {
    private Zip() {}

    /** 压缩；若压缩后反而更大（极短输入），返回原数据并在首字节标记。 */
    public static byte[] deflate(byte[] data) {
        if (data.length < 64) {
            byte[] out = new byte[data.length + 1];
            out[0] = 0; // 未压缩
            System.arraycopy(data, 0, out, 1, data.length);
            return out;
        }
        Deflater d = new Deflater(Deflater.BEST_SPEED);
        try {
            d.setInput(data);
            d.finish();
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(64, data.length / 4));
            out.write(1); // 已压缩
            byte[] buf = new byte[8192];
            while (!d.finished()) {
                int n = d.deflate(buf);
                out.write(buf, 0, n);
            }
            byte[] compressed = out.toByteArray();
            if (compressed.length >= data.length + 1) {
                byte[] raw = new byte[data.length + 1];
                raw[0] = 0;
                System.arraycopy(data, 0, raw, 1, data.length);
                return raw;
            }
            return compressed;
        } finally {
            d.end();
        }
    }

    public static byte[] inflate(byte[] data, int maxLen) {
        if (data.length == 0) return new byte[0];
        if (data[0] == 0) {
            byte[] out = new byte[data.length - 1];
            System.arraycopy(data, 1, out, 0, out.length);
            return out;
        }
        Inflater inf = new Inflater();
        try {
            inf.setInput(data, 1, data.length - 1);
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(64, data.length * 3));
            byte[] buf = new byte[8192];
            while (!inf.finished()) {
                int n = inf.inflate(buf);
                if (n == 0 && inf.needsInput()) break;
                out.write(buf, 0, n);
                if (out.size() > maxLen) throw new IllegalStateException("解压超过上限");
            }
            return out.toByteArray();
        } catch (DataFormatException e) {
            throw new IllegalStateException("解压失败", e);
        } finally {
            inf.end();
        }
    }
}
