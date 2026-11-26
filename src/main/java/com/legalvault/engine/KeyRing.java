package com.legalvault.engine;

import com.legalvault.crypto.Bytes;
import com.legalvault.crypto.Hkdf;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 一位成员持有的"很少的客户端状态"：
 * <ul>
 *   <li>uid（32B，公开）</li>
 *   <li>各世代群组密钥 GK_e（每世代 32B）</li>
 * </ul>
 * 没有任何按关键词的状态：索引纯追加，检索只需按公开的批次清单逐一派生标签。
 * 100 万份文档、上千批次，客户端状态仍只有几百字节。
 */
public final class KeyRing {
    private final byte[] uid;
    private final Map<Integer, byte[]> groupKeys = new LinkedHashMap<>();
    private byte[] masterKey; // 仅管理员持有

    public KeyRing(byte[] uid) {
        if (uid == null || uid.length != 32) throw new IllegalArgumentException("uid 必须 32 字节");
        this.uid = uid.clone();
    }

    public byte[] uid() {
        return uid.clone();
    }

    public boolean isAdmin() {
        return masterKey != null;
    }

    public void setMasterKey(byte[] mk) {
        this.masterKey = mk == null ? null : mk.clone();
    }

    public byte[] masterKey() {
        if (masterKey == null) throw new IllegalStateException("该成员不持有主密钥");
        return masterKey.clone();
    }

    public void putEpoch(int epoch, byte[] gk) {
        if (gk.length != 32) throw new IllegalArgumentException("群组密钥必须 32 字节");
        groupKeys.put(epoch, gk.clone());
    }

    public void removeEpoch(int epoch) {
        groupKeys.remove(epoch);
    }

    public boolean has(int epoch) {
        return groupKeys.containsKey(epoch);
    }

    public byte[] groupKey(int epoch) {
        byte[] gk = groupKeys.get(epoch);
        if (gk == null) throw new IllegalStateException("缺少第 " + epoch + " 世代密钥（未授权或已被吊销）");
        return gk.clone();
    }

    public List<Integer> epochs() {
        return new ArrayList<>(groupKeys.keySet());
    }

    public int maxEpoch() {
        int m = 0;
        for (int e : groupKeys.keySet()) m = Math.max(m, e);
        return m;
    }

    public int epochCount() {
        return groupKeys.size();
    }

    /** 不含主密钥的状态字节数（用于说明"客户端状态很小"）。 */
    public int stateBytes() {
        int n = 32;
        for (byte[] k : groupKeys.values()) n += k.length + 4;
        return n;
    }

    public static byte[] deriveGroupKey(byte[] masterKey, byte[] uid, int epoch) {
        return Hkdf.derive(masterKey, uid, Bytes.utf8("lv/gk/v1|" + epoch), 32);
    }
}
