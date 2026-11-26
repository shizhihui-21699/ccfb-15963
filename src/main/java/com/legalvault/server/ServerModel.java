package com.legalvault.server;

import java.util.List;

/**
 * 云端可见的数据结构。除公开元数据（批次序号与世代、成员公钥与姓名、时间戳）外，
 * 所有业务字段都是密文或伪随机标签；云端无法据此外推关键词、当事人或文书内容。
 * <p>批次一经创建即<b>不可变</b>：不存在"向已有批次追加"。这是前向隐私的协议不变量——
 * 检索令牌揭示的 GGM 叶子只覆盖到某个批次序号，之后的新批次必然使用更大的序号，
 * 其叶密钥不可由旧令牌推出。
 */
public final class ServerModel {
    private ServerModel() {}

    /** 库级公开元数据：uid 仅作为客户端派生令牌的命名空间种子。 */
    public record VaultRow(byte[] uid, int epoch, long createdAt) {}

    public record MemberRow(byte[] memberId, byte[] signPub, byte[] kxPub, String displayName,
                            int perms, long addedAt, boolean revoked) {}

    /** 群组密钥封装：每位成员每个世代一条，云端只存封装后的字节。 */
    public record EnvelopeRow(int epoch, byte[] memberId, byte[] ephemeralPub, byte[] wrapped) {}

    /** 批次：batchId 全局唯一；epochIndex 为"本世代内第几个批次"，即 GGM 叶下标。 */
    public record BatchRow(long batchId, int epoch, int epochIndex, long createdAt) {}

    /** 索引条目：label 为伪随机标签（全局唯一）；ciphertext 为定长填充后加密的 (docId,ver) 列表。 */
    public record EntryRow(byte[] label, long batchId, int epoch, byte[] ciphertext) {}

    /** 文档行：docId 为不可关联的随机标识；meta/body 均为密文。 */
    public record DocRow(byte[] docId, int epoch, byte[] meta, byte[] body, long updatedAt) {}

    /** 审计记录：成员对 digest 签名，服务端串成哈希链。 */
    public record AuditRow(long seq, long ts, byte[] memberId, int op, byte[] digest, long nonce,
                           byte[] prevHash, byte[] hash, byte[] sig) {}

    public record Stats(long batches, long entries, long docs, long members, int epoch) {}

    /** 条目标签与密文（客户端算好）。 */
    public record LabelValue(byte[] label, byte[] ciphertext) {}

    /** 新建一个批次并原子写入其条目与文档。expectedEpochIndex 用于并发 CAS。 */
    public record FlushRequest(int epoch, int expectedEpochIndex, List<LabelValue> entries,
                               List<DocRow> docs) {}

    /** 不新建批次的原子变更：文档 upsert / 物理删除。 */
    public record Mutation(List<DocRow> upsertDocs, List<byte[]> deleteDocs) {
        public static Mutation empty() {
            return new Mutation(List.of(), List.of());
        }
    }

    /**
     * 索引压实：把有效内容重写进一个新批次，并物理删除指定旧批次的全部条目。
     * <p>压实发生在<b>同一世代</b>内且不暴露任何检索令牌；它只是"把旧批次内容搬家后删除"，
     * 因此不削弱前向隐私（旧批次对应的检索令牌本来就只针对历史数据）。
     */
    public record CompactRequest(int epoch, int expectedEpochIndex, List<LabelValue> entries,
                                 List<Long> dropBatches) {}
}
