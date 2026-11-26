package com.legalvault.model;

import com.legalvault.util.Codec;

import java.util.ArrayList;
import java.util.List;

/**
 * 一个索引条目的明文：本批次中命中该变体的若干 (docId, 文档版本)。
 * <p>加密时整体填充到容量桶，云端只能看到"桶级别"的文档频次。
 * <p>版本号是"旧结果失效"的关键：检索只接受版本等于当前元数据版本的条目，
 * 因此被更新/删除的文档即使旧条目仍在索引里，也不会被当作有效命中返回。
 */
public final class EntryPayload {
    /**
     * 明文容量桶。记录长度为 {@code 4 + 20n}，故桶按 2 的幂设置并让
     * {@link com.legalvault.engine.Vault#MAX_DOCS_PER_ENTRY} 恰好贴边，
     * 避免"4004B 载荷填进 6144B 桶"造成的空间浪费。
     */
    public static final int[] BUCKET_SIZES =
            {64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536};

    public final List<byte[]> docIds = new ArrayList<>();
    public final List<Integer> versions = new ArrayList<>();

    public int size() {
        return docIds.size();
    }

    public void add(byte[] docId, int version) {
        docIds.add(docId);
        versions.add(version);
    }

    public byte[] encode() {
        Codec c = new Codec();
        c.i32(docIds.size());
        for (int i = 0; i < docIds.size(); i++) c.raw(docIds.get(i)).i32(versions.get(i));
        return c.toBytes();
    }

    public static EntryPayload decode(byte[] b) {
        Codec c = Codec.reader(b);
        int n = c.i32();
        if (n < 0 || n > 4_000_000) throw new IllegalArgumentException("条目数量非法");
        EntryPayload p = new EntryPayload();
        for (int i = 0; i < n; i++) {
            p.docIds.add(c.raw(16));
            p.versions.add(c.i32());
        }
        return p;
    }

    /** 含 n 条记录时的明文长度上界，用于确定桶。 */
    public static int encodedLen(int n) {
        return 4 + n * (16 + 4);
    }
}
