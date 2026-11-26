package com.legalvault.model;

import com.legalvault.util.Codec;

import java.util.ArrayList;
import java.util.List;

/**
 * 文档的加密元数据（客户端加密后作为云端密文行）。
 * <p>{@code version} 是"旧结果失效"的核心：索引条目携带写入时的文档版本，检索时只有
 * "条目版本 == 当前元数据版本 且未删除"的文档才会返回。因此即使云端保留了旧索引条目，
 * 被更新/删除的文档也不会再被搜出。
 * <p>{@code batches} 记录该文档各版本写入过的批次号，供可选的物理回收（purge）精确定位旧条目。
 */
public final class DocMeta {
    public static final int DELETED_VERSION_MARK = -1;

    public byte[] docId;
    public String title = "";
    public String caseNo = "";
    public List<String> parties = new ArrayList<>();
    public String cause = "";
    public int version;
    public boolean deleted;
    public long createdAt;
    public long updatedAt;
    public byte[] author = new byte[0];
    public List<Long> batches = new ArrayList<>();

    public DocMeta copy() {
        DocMeta m = new DocMeta();
        m.docId = docId;
        m.title = title;
        m.caseNo = caseNo;
        m.parties = new ArrayList<>(parties);
        m.cause = cause;
        m.version = version;
        m.deleted = deleted;
        m.createdAt = createdAt;
        m.updatedAt = updatedAt;
        m.author = author;
        m.batches = new ArrayList<>(batches);
        return m;
    }

    public byte[] encode() {
        Codec c = new Codec();
        c.bytes(docId).str(title).str(caseNo).strList(parties).str(cause)
                .i32(version).bool(deleted).i64(createdAt).i64(updatedAt).bytes(author)
                .i32(batches.size());
        for (long b : batches) c.i64(b);
        return c.toBytes();
    }

    public static DocMeta decode(byte[] b) {
        Codec c = Codec.reader(b);
        DocMeta m = new DocMeta();
        m.docId = c.bytes();
        m.title = c.str();
        m.caseNo = c.str();
        m.parties = c.strList();
        m.cause = c.str();
        m.version = c.i32();
        m.deleted = c.bool();
        m.createdAt = c.i64();
        m.updatedAt = c.i64();
        m.author = c.bytes();
        int n = c.i32();
        if (n < 0 || n > 1_000_000) throw new IllegalArgumentException("批次列表非法");
        for (int i = 0; i < n; i++) m.batches.add(c.i64());
        return m;
    }
}
