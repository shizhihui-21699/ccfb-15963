package com.legalvault.engine;

import com.legalvault.crypto.Bytes;
import com.legalvault.crypto.Hkdf;
import com.legalvault.crypto.Prf;

/**
 * 全部密钥派生集中于此，便于审计。域分隔字符串属于协议，改动会破坏兼容性。
 *
 * <pre>
 *  MK                        32B  客户端主密钥（永不上云）
 *  uid                       32B  公开随机库标识（云端存，作 HKDF salt）
 *  GK_e = HKDF(MK, salt=uid, "lv/gk/v1|e")          第 e 世代群组密钥（随吊销轮换）
 *  IK_e = HKDF(GK_e, "lv/ik/v1")                    第 e 世代索引密钥
 *  BK_{e,b} = HKDF(GK_e, "lv/batch/v1|b")           第 e 世代第 b 批次的标签密钥（b=epochIndex）
 *  tw(v)    = HMAC(IK_e, "tw|" || v)                变体 v 的检索令牌（仅在客户端内部使用）
 *  label(v) = HMAC(BK_{e,b}, "L|" || tw(v))[0:16]   批次内 v 的索引标签（服务器可见）
 *  kEntry   = HKDF(GK_e, "lv/entry/v1" || label)    单条目加密密钥
 *  kDoc     = HKDF(GK_e, "lv/doc/v1"   || docId)    单文档正文密钥
 *  kMeta    = HKDF(GK_e, "lv/meta/v1"  || docId)    单文档元数据密钥
 * </pre>
 *
 * <p><b>前向隐私的落点</b>：标签由"每批次独立的 BK"派生，而 BK 只能由持有 GK 的客户端算出。
 * 服务器在写入时只收到伪随机标签，在检索时收到的也只是另一批伪随机标签——
 * 它从未见过 tw，也没有 BK。因此当新文档写入新批次时，其标签与任何历史检索都无计算关系。
 */
public final class KeyDerivation {
    public static final int LABEL_LEN = 16;

    private KeyDerivation() {}

    public static byte[] groupKey(byte[] masterKey, byte[] uid, int epoch) {
        return Hkdf.derive(masterKey, uid, Bytes.utf8("lv/gk/v1|" + epoch), 32);
    }

    public static byte[] indexKey(byte[] groupKey) {
        return Hkdf.derive(groupKey, "lv/ik/v1", 32);
    }

    public static byte[] batchKey(byte[] groupKey, int epochIndex) {
        return Hkdf.derive(groupKey, "lv/batch/v1|" + epochIndex, 32);
    }

    /** 变体 → 检索令牌。只在客户端内部流转，绝不发给服务器。 */
    public static byte[] termToken(byte[] indexKey, String variant) {
        return Prf.hmac(indexKey, Bytes.utf8("tw|"), Bytes.utf8(variant));
    }

    /** 批次标签：variant 先经 termToken 再与批次密钥绑定，两层单向派生。 */
    public static byte[] label(byte[] batchKey, String variant, byte[] indexKey) {
        return Prf.of(batchKey, LABEL_LEN, Bytes.utf8("L|"), termToken(indexKey, variant));
    }

    public static byte[] label(byte[] batchKey, byte[] termToken) {
        return Prf.of(batchKey, LABEL_LEN, Bytes.utf8("L|"), termToken);
    }

    public static byte[] entryKey(byte[] groupKey, byte[] label) {
        return Hkdf.derive(groupKey, new byte[0], Bytes.concat(Bytes.utf8("lv/entry/v1"), label), 32);
    }

    public static byte[] docKey(byte[] groupKey, byte[] docId) {
        return Hkdf.derive(groupKey, new byte[0], Bytes.concat(Bytes.utf8("lv/doc/v1"), docId), 32);
    }
    public static byte[] metaKey(byte[] groupKey, byte[] docId) {
        return Hkdf.derive(groupKey, new byte[0], Bytes.concat(Bytes.utf8("lv/meta/v1"), docId), 32);
    }

    /** 随机种子 → 16 字节文档标识（与明文无关，不可关联）。 */
    public static byte[] newDocId(byte[] seed) {
        return java.util.Arrays.copyOf(Bytes.sha256(Bytes.utf8("lv/docid/v1"), seed), 16);
    }

    /** 请求摘要：op + 库 + 成员 + nonce + 时间戳 + 载荷哈希，全部纳入签名。 */
    public static byte[] requestDigest(String op, byte[] uid, byte[] memberId, long nonce, long ts,
                                       byte[] payload) {
        return Bytes.sha256(Bytes.lp(
                Bytes.utf8("lv/req/v1"), Bytes.utf8(op), uid, memberId,
                Bytes.u64(nonce), Bytes.u64(ts), Bytes.sha256(payload)));
    }
}
