package com.legalvault.server;

import com.legalvault.server.ServerModel.*;

import java.util.List;

/**
 * 云端存储抽象。实现方只接触密文与伪随机标签。
 * <p>{@link #flush} 在单事务内完成"世代内序号 CAS + 建批次 + 写条目与文档"，
 * 保证检索永远不会看到索引与文档不一致的中间状态。
 */
public interface Store extends AutoCloseable {
    VaultRow vault();

    void putVault(VaultRow vault);

    MemberRow getMember(byte[] memberId);

    List<MemberRow> members();

    void putMember(MemberRow member);

    void putEnvelopes(List<EnvelopeRow> rows);

    void deleteEnvelopes(byte[] memberId);

    List<EnvelopeRow> envelopes(int epoch);

    List<EnvelopeRow> envelopesFor(byte[] memberId);

    List<BatchRow> batches();

    BatchRow latestBatch();

    /** 该世代下一个批次的 epochIndex（= 该世代已有批次数）。 */
    int nextEpochIndex(int epoch);

    /** 原子：校验 expectedEpochIndex → 建批次 → 写条目与文档。返回新批次号。 */
    long flush(FlushRequest req);

    /** 原子：建批次写入压实后的条目，并删除旧批次及其条目。 */
    long compact(CompactRequest req);

    /** 删除指定批次的全部条目与批次行，返回删除的条目数。 */
    int dropBatches(List<Long> batchIds);

    /** 原子：文档 upsert / 物理删除。 */
    void apply(Mutation mutation);

    /** 按标签批量读取条目；未命中位置为 null。 */
    List<EntryRow> getEntries(List<byte[]> labels);

    DocRow getDoc(byte[] docId);

    /** 只读元数据列（body 置空），用于检索后的版本过滤。 */
    List<DocRow> getMetas(List<byte[]> docIds);

    List<DocRow> getDocs(List<byte[]> docIds);

    /** 枚举全部文档标识（用于索引压实重建）。云端只吐出随机标识，无明文语义。 */
    List<byte[]> allDocIds();

    void appendAudit(AuditRow row);

    List<AuditRow> audit();

    boolean useNonce(byte[] memberId, long nonce);

    Stats stats();

    @Override
    void close();
}
