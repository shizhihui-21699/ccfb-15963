package com.legalvault;

import com.legalvault.engine.RequestGateway;
import com.legalvault.engine.Vault;
import com.legalvault.model.Document;
import com.legalvault.model.MemberKeys;
import com.legalvault.model.Perm;
import com.legalvault.server.MemoryStore;
import com.legalvault.server.RequestRejectedException;
import com.legalvault.server.ServerModel.AuditRow;
import com.legalvault.testutil.Fixtures;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** 请求网关：身份签名、权限位、防重放、审计链。 */
class GatewayTest {

    @Test
    void validRequestSucceedsAndIsAudited() {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "首席合伙人", false);
        RequestGateway gw = new RequestGateway(store);

        var req = gw.sign("search", RequestGateway.OP_SEARCH, admin.keys(), admin.uid(),
                "张三".getBytes());
        List<?> out = gw.submit(req, "search", RequestGateway.OP_SEARCH, Perm.READ_ONLY,
                admin.keys(), () -> admin.search("张三"));
        assertNotNull(out);
        assertEquals(1, store.audit().size());
        assertTrue(gw.verifyAuditChain(), "审计哈希链应完整");
    }

    @Test
    void memberWithoutPermissionIsRejected() {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "首席合伙人", false);
        MemberKeys reader = MemberKeys.generate();
        admin.addMember("只读律师", Perm.READ_ONLY, reader);
        RequestGateway gw = new RequestGateway(store);

        // 只读成员尝试执行"删除"所需权限
        var req = gw.sign("delete", RequestGateway.OP_DELETE, reader, admin.uid(), new byte[0]);
        var ex = assertThrows(RequestRejectedException.class,
                () -> gw.submit(req, "delete", RequestGateway.OP_DELETE, Perm.ALL, reader, () -> null));
        assertEquals(RequestRejectedException.Reason.FORBIDDEN, ex.reason());
        // 只读成员可以检索
        var req2 = gw.sign("search", RequestGateway.OP_SEARCH, reader, admin.uid(), new byte[0]);
        assertDoesNotThrow(() -> gw.submit(req2, "search", RequestGateway.OP_SEARCH, Perm.READ_ONLY,
                reader, () -> admin.search("张三")));
    }

    @Test
    void replayedNonceIsRejected() {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "合伙人", false);
        RequestGateway gw = new RequestGateway(store);

        var req = gw.sign("search", RequestGateway.OP_SEARCH, admin.keys(), admin.uid(), new byte[0]);
        gw.submit(req, "search", RequestGateway.OP_SEARCH, Perm.READ_ONLY, admin.keys(),
                () -> admin.search("x"));
        // 原样重放同一请求
        var ex = assertThrows(RequestRejectedException.class,
                () -> gw.submit(req, "search", RequestGateway.OP_SEARCH, Perm.READ_ONLY,
                        admin.keys(), () -> admin.search("x")));
        assertEquals(RequestRejectedException.Reason.REPLAY, ex.reason());
    }

    @Test
    void tamperedSignatureIsRejected() {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "合伙人", false);
        RequestGateway gw = new RequestGateway(store);

        var req = gw.sign("search", RequestGateway.OP_SEARCH, admin.keys(), admin.uid(), new byte[0]);
        byte[] badSig = req.sig().clone();
        badSig[0] ^= 1;
        var tampered = new RequestGateway.SignedRequest(req.memberId(), req.nonce(), req.ts(),
                req.payload(), badSig);
        var ex = assertThrows(RequestRejectedException.class,
                () -> gw.submit(tampered, "search", RequestGateway.OP_SEARCH, Perm.READ_ONLY,
                        admin.keys(), () -> admin.search("x")));
        assertEquals(RequestRejectedException.Reason.BAD_SIGNATURE, ex.reason());
    }

    @Test
    void unknownMemberAndRevokedMemberAreRejected() {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "合伙人", false);
        RequestGateway gw = new RequestGateway(store);

        MemberKeys stranger = MemberKeys.generate();
        var req = gw.sign("search", RequestGateway.OP_SEARCH, stranger, admin.uid(), new byte[0]);
        var ex1 = assertThrows(RequestRejectedException.class,
                () -> gw.verify(req, "search", RequestGateway.OP_SEARCH, Perm.READ_ONLY));
        assertEquals(RequestRejectedException.Reason.UNKNOWN_MEMBER, ex1.reason());

        MemberKeys leaving = MemberKeys.generate();
        admin.addMember("离职律师", Perm.LAWYER, leaving);
        admin.revokeMember(leaving.memberId());
        var req2 = gw.sign("search", RequestGateway.OP_SEARCH, leaving, admin.uid(), new byte[0]);
        var ex2 = assertThrows(RequestRejectedException.class,
                () -> gw.verify(req2, "search", RequestGateway.OP_SEARCH, Perm.READ_ONLY));
        // 吊销后其成员记录仍在但 revoked=true
        assertTrue(ex2.reason() == RequestRejectedException.Reason.REVOKED);
    }

    @Test
    void auditChainDetectsTampering() throws Exception {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "合伙人", false);
        RequestGateway gw = new RequestGateway(store);
        for (int i = 0; i < 5; i++) {
            var req = gw.sign("search", RequestGateway.OP_SEARCH, admin.keys(), admin.uid(), new byte[0]);
            gw.submit(req, "search", RequestGateway.OP_SEARCH, Perm.READ_ONLY, admin.keys(),
                    () -> admin.search("x"));
        }
        assertTrue(gw.verifyAuditChain());

        // 模拟云端篡改：直接把存储里的第一条审计记录改掉
        AuditRow first = store.audit().get(0);
        AuditRow tampered = new AuditRow(first.seq(), first.ts(), first.memberId(), first.op(),
                new byte[32], first.nonce(), first.prevHash(), first.hash(), first.sig());
        store.tamperAuditForTest(0, tampered);

        assertFalse(gw.verifyAuditChain(), "篡改后哈希链校验应失败");
    }
}
