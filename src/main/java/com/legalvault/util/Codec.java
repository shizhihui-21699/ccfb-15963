package com.legalvault.util;

import com.legalvault.crypto.Bytes;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * 确定性二进制编解码。用于请求/条目/状态的序列化，保证签名与 AAD 计算可复现。
 * 不依赖反射或第三方库，字段顺序即编码顺序。
 */
public final class Codec {
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private byte[] buf;
    private int pos;

    public Codec() {}

    private Codec(byte[] buf) {
        this.buf = buf;
    }

    public static Codec reader(byte[] b) {
        return new Codec(b);
    }

    // ---------- 写 ----------
    public Codec u8(int v) {
        out.write(v & 0xff);
        return this;
    }

    public Codec u16(int v) {
        out.write((v >>> 8) & 0xff);
        out.write(v & 0xff);
        return this;
    }

    public Codec i32(int v) {
        out.write((v >>> 24) & 0xff);
        out.write((v >>> 16) & 0xff);
        out.write((v >>> 8) & 0xff);
        out.write(v & 0xff);
        return this;
    }

    public Codec i64(long v) {
        for (int s = 56; s >= 0; s -= 8) out.write((int) (v >>> s) & 0xff);
        return this;
    }

    public Codec raw(byte[] b) {
        out.writeBytes(b);
        return this;
    }

    /** 长度前缀字节串。 */
    public Codec bytes(byte[] b) {
        i32(b.length);
        out.writeBytes(b);
        return this;
    }

    public Codec str(String s) {
        return bytes(s.getBytes(StandardCharsets.UTF_8));
    }

    public Codec bool(boolean v) {
        return u8(v ? 1 : 0);
    }

    public Codec bytesList(List<byte[]> list) {
        i32(list.size());
        for (byte[] b : list) bytes(b);
        return this;
    }

    public Codec strList(List<String> list) {
        i32(list.size());
        for (String s : list) str(s);
        return this;
    }

    public byte[] toBytes() {
        return out.toByteArray();
    }

    // ---------- 读 ----------
    public int u8() {
        require(1);
        return buf[pos++] & 0xff;
    }

    public int u16() {
        require(2);
        int v = ((buf[pos] & 0xff) << 8) | (buf[pos + 1] & 0xff);
        pos += 2;
        return v;
    }

    public int i32() {
        require(4);
        int v = ((buf[pos] & 0xff) << 24) | ((buf[pos + 1] & 0xff) << 16)
                | ((buf[pos + 2] & 0xff) << 8) | (buf[pos + 3] & 0xff);
        pos += 4;
        return v;
    }

    public long i64() {
        require(8);
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (buf[pos + i] & 0xff);
        pos += 8;
        return v;
    }

    public byte[] raw(int n) {
        require(n);
        byte[] b = Arrays.copyOfRange(buf, pos, pos + n);
        pos += n;
        return b;
    }

    public byte[] bytes() {
        int n = i32();
        if (n < 0 || n > buf.length - pos) throw new IllegalArgumentException("长度越界: " + n);
        return raw(n);
    }

    public String str() {
        return new String(bytes(), StandardCharsets.UTF_8);
    }

    public boolean bool() {
        return u8() != 0;
    }

    public List<byte[]> bytesList() {
        int n = i32();
        if (n < 0 || n > 1_000_000) throw new IllegalArgumentException("列表长度非法");
        List<byte[]> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) out.add(bytes());
        return out;
    }

    public List<String> strList() {
        int n = i32();
        if (n < 0 || n > 1_000_000) throw new IllegalArgumentException("列表长度非法");
        List<String> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) out.add(str());
        return out;
    }

    public boolean hasMore() {
        return pos < buf.length;
    }

    public int remaining() {
        return buf.length - pos;
    }

    private void require(int n) {
        if (n < 0 || pos + n > buf.length) throw new IllegalArgumentException("数据截断");
    }

    public static byte[] of(byte[]... parts) {
        Codec c = new Codec();
        for (byte[] p : parts) c.bytes(p);
        return c.toBytes();
    }

    public static byte[] concat(byte[] a, byte[] b) {
        return Bytes.concat(a, b);
    }
}
