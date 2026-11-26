package com.legalvault.engine;

import com.legalvault.crypto.Bytes;
import com.legalvault.crypto.Signatures;
import com.legalvault.model.MemberKeys;
import com.legalvault.model.Perm;
import com.legalvault.server.*;
import com.legalvault.server.ServerModel.*;

import java.security.PublicKey;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 请求网关：把"客户端引擎"的操作包在带签名的请求里，由服务端校验后再执行。
 * <p>这一层实现"多名律师共享检索权限"的协议约束：
 * <ul>
 *   <li><b>身份</b>：Ed25519 签名，公钥在成员注册时登记；</li>
 *   <li><b>权限</b>：按成员权限位放行不同操作（检索/入档/删除/管理）；</li>
 *   <li><b>防重放</b>：每个成员维护单调 nonce，服务端去重；</li>
 *   <li><b>防篡改</b>：签名覆盖 op + 库标识 + 成员 + nonce + 时间戳 + 载荷摘要；</li>
 *   <li><b>审计</b>：每次调用追加签名审计记录，服务端串成哈希链。</li>
 * </ul>
 * <p>注意：这一层保护的是"谁能对云端做什么"。索引本身的机密性/前向隐私由 {@link Vault}
 * 的加解密与标签派生保证——即使服务端完全不可信，也拿不到明文。
 */
public final class RequestGateway {
    /** 允许的时钟偏差（毫秒）。 */
    public static final long CLOCK_SKEW_MS = 5 * 60 * 1000;

    /** 操作码，写入审计。 */
    public static final int OP_SEARCH = 1;
    public static final int OP_INGEST = 2;
    public static final int OP_DELETE = 3;
    public static final int OP_ADMIN = 4;

    private final Store store;
    private final AtomicLong nonceSeq = new AtomicLong(System.currentTimeMillis() * 1000);

    public RequestGateway(Store store) {
        this.store = store;
    }

    /** 一次已签名的请求。载荷是该操作对应的业务参数（由调用方序列化）。 */
    public record SignedRequest(byte[] memberId, long nonce, long ts, byte[] payload, byte[] sig) {}

    /**
     * 为一个操作构造签名请求。
     * @param op      操作码（OP_*）
     * @param payload 业务载荷（无敏感明文约束：载荷本身就是调用方的选择，可为空）
     */
    public SignedRequest sign(String op, int opCode, MemberKeys keys, byte[] uid, byte[] payload) {
        long nonce = nonceSeq.incrementAndGet();
        long ts = System.currentTimeMillis();
        byte[] memberId = keys.memberId();
        byte[] digest = KeyDerivation.requestDigest(op, uid, memberId, nonce, ts, payload);
        byte[] sig = Signatures.sign(keys.signPrivate(), digest);
        return new SignedRequest(memberId, nonce, ts, payload, sig);
    }

    /**
     * 校验并执行：先验证成员、权限、签名、时间戳、nonce，再执行 {@code action}，最后追加<b>已签名</b>的审计记录。
     * @return action 的结果
     */
    public <T> T submit(SignedRequest req, String op, int opCode, Perm required,
                        MemberKeys signer, java.util.function.Supplier<T> action) {
        verify(req, op, opCode, required);
        byte[] uid = store.vault().uid();
        T result = action.get();

        byte[] digest = KeyDerivation.requestDigest(op, uid, req.memberId(), req.nonce(), req.ts(), req.payload());
        appendAudit(req.memberId(), opCode, digest, req.nonce(), signer);
        return result;
    }

    /** 只校验不执行（用于只读操作）。 */
    public MemberRow verify(SignedRequest req, String op, int opCode, Perm required) {
        VaultRow vault = store.vault();
        if (vault == null) throw new RequestRejectedException(RequestRejectedException.Reason.MALFORMED, "云端库不存在");

        MemberRow member = store.getMember(req.memberId());
        if (member == null) {
            throw new RequestRejectedException(RequestRejectedException.Reason.UNKNOWN_MEMBER, "未注册的成员");
        }
        if (member.revoked()) {
            throw new RequestRejectedException(RequestRejectedException.Reason.REVOKED, "成员已被吊销");
        }
        Perm have = Perm.fromBits(member.perms());
        if (!satisfies(have, required)) {
            throw new RequestRejectedException(RequestRejectedException.Reason.FORBIDDEN,
                    "权限不足：需要 " + required + "，实际 " + have);
        }
        long now = System.currentTimeMillis();
        if (Math.abs(now - req.ts()) > CLOCK_SKEW_MS) {
            throw new RequestRejectedException(RequestRejectedException.Reason.BAD_SIGNATURE, "请求时间戳超出允许偏差");
        }
        byte[] digest = KeyDerivation.requestDigest(op, vault.uid(), req.memberId(), req.nonce(), req.ts(), req.payload());
        PublicKey pub = Signatures.decodePublic(member.signPub());
        if (!Signatures.verify(pub, digest, req.sig())) {
            throw new RequestRejectedException(RequestRejectedException.Reason.BAD_SIGNATURE, "签名校验失败");
        }
        if (!store.useNonce(req.memberId(), req.nonce())) {
            throw new RequestRejectedException(RequestRejectedException.Reason.REPLAY, "检测到重放的 nonce");
        }
        return member;
    }

    private void appendAudit(byte[] memberId, int opCode, byte[] digest, long nonce, MemberKeys signer) {
        List<AuditRow> existing = store.audit();
        long seq = existing.isEmpty() ? 1 : existing.get(existing.size() - 1).seq() + 1;
        byte[] prevHash = existing.isEmpty() ? new byte[32] : existing.get(existing.size() - 1).hash();
        long ts = System.currentTimeMillis();
        byte[] hash = auditHash(seq, ts, memberId, opCode, digest, prevHash);
        byte[] sig = signer != null ? Signatures.sign(signer.signPrivate(), hash) : new byte[0];
        store.appendAudit(new AuditRow(seq, ts, memberId, opCode, digest, nonce, prevHash, hash, sig));
    }

    private static byte[] auditHash(long seq, long ts, byte[] memberId, int op, byte[] digest, byte[] prevHash) {
        return Bytes.sha256(Bytes.lp(Bytes.utf8("lv/audit/v1"),
                Bytes.u64(seq), Bytes.u64(ts), memberId, Bytes.u32(op), digest, prevHash));
    }

    /** 校验审计哈希链完整性，并在有公钥时校验每条签名（检测云端删改历史）。 */
    public boolean verifyAuditChain() {
        List<AuditRow> rows = store.audit();
        byte[] prev = new byte[32];
        long expectSeq = 1;
        for (AuditRow r : rows) {
            if (r.seq() != expectSeq) return false;
            if (!Bytes.ctEquals(prev, r.prevHash())) return false;
            byte[] hash = auditHash(r.seq(), r.ts(), r.memberId(), r.op(), r.digest(), prev);
            if (!Bytes.ctEquals(hash, r.hash())) return false;
            if (r.sig().length > 0) {
                MemberRow m = store.getMember(r.memberId());
                if (m != null && !Signatures.verify(Signatures.decodePublic(m.signPub()), hash, r.sig())) {
                    return false;
                }
            }
            prev = r.hash();
            expectSeq++;
        }
        return true;
    }

    /** 权限包含关系：实际权限必须覆盖所需权限。 */
    private static boolean satisfies(Perm have, Perm need) {
        return (!need.search() || have.search())
                && (!need.ingest() || have.ingest())
                && (!need.delete() || have.delete())
                && (!need.admin() || have.admin());
    }
}
