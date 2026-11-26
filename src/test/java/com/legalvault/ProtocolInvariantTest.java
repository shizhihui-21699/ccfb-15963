package com.legalvault;

import com.legalvault.engine.KeyDerivation;
import com.legalvault.engine.Vault;
import com.legalvault.model.Document;
import com.legalvault.server.MemoryStore;
import com.legalvault.server.ServerModel.*;
import com.legalvault.testutil.Fixtures;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 协议层不变量：<b>云端的任何存储内容里都不包含检索令牌 tw</b>。
 * <p>这是"云端无法把检索与索引对上号"的根本原因。本测试不依赖设计陈述，
 * 而是实际算出客户端用到的 tw，再去逐个检查云端所有可见字节。
 */
class ProtocolInvariantTest {

    @Test
    void cloudNeverSeesTermTokens() throws Exception {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);

        // 让同一关键词横跨多个批次，确保各种路径都被覆盖
        for (int i = 0; i < 5; i++) {
            v.add(Document.of("张三诉李四第" + i + "案", "", List.of("张三", "李四"), "民间借贷纠纷"));
            v.flush();
            v.search("张三");
            v.search("民间借贷");
        }

        // 计算客户端会用到的一些 tw（需要该世代的 GroupKey）
        byte[] gk = v.keyRing().groupKey(v.epoch());
        byte[] ik = KeyDerivation.indexKey(gk);
        List<String> terms = List.of("b|张三", "b|李四", "b|民间", "b|借贷", "p|zhangsan", "p|lisi", "b|借款");
        List<byte[]> tokens = new ArrayList<>();
        for (String t : terms) tokens.add(KeyDerivation.termToken(ik, t));

        // 收集云端的全部可见字节
        byte[] cloud = concatAll(store);

        for (int i = 0; i < tokens.size(); i++) {
            byte[] tok = tokens.get(i);
            // 全量匹配，以及截断到 8/16 字节的匹配（防止"前缀恰好泄漏"）
            assertFalse(contains(cloud, tok), "云端出现了检索令牌: " + terms.get(i));
            assertFalse(contains(cloud, Arrays.copyOf(tok, 16)), "云端出现令牌前缀: " + terms.get(i));
            assertFalse(contains(cloud, Arrays.copyOf(tok, 8)), "云端出现令牌 8 字节前缀: " + terms.get(i));
        }
    }

    @Test
    void cloudNeverSeesPlaintextOrGroupKey() throws Exception {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);
        v.add(Document.of("张三诉李四民间借贷纠纷", "（2023）京0101民初100号",
                List.of("张三", "李四"), "民间借贷纠纷", "原告张三主张被告李四偿还借款十万元。"));
        v.flush();
        v.search("张三");

        byte[] cloud = concatAll(store);
        for (String s : List.of("张三", "李四", "民间借贷纠纷", "京0101", "偿还借款")) {
            assertFalse(contains(cloud, s.getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                    "云端出现明文: " + s);
        }
        // 群组密钥本身也不得出现
        assertFalse(contains(cloud, v.keyRing().groupKey(v.epoch())), "云端出现群组密钥");
    }

    // ---------------------------------------------------------------- helpers

    /** 把 MemoryStore 里所有可见字段序列化成一坨字节。 */
    private static byte[] concatAll(MemoryStore store) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (EntryRow r : store.allEntries()) {
            out.write(r.label());
            out.write(r.ciphertext());
        }
        for (byte[] id : store.allDocIds()) {
            DocRow d = store.getDoc(id);
            if (d == null) continue;
            out.write(d.docId());
            out.write(d.meta());
            out.write(d.body());
        }
        for (VaultRow vr : store.vault() == null ? List.<VaultRow>of() : List.of(store.vault())) {
            out.write(vr.uid());
        }
        for (int e = 0; e < 10; e++) {
            for (EnvelopeRow env : store.envelopes(e)) {
                out.write(env.memberId());
                out.write(env.ephemeralPub());
                out.write(env.wrapped());
            }
        }
        for (AuditRow a : store.audit()) {
            out.write(a.digest());
            out.write(a.hash());
            out.write(a.prevHash());
        }
        return out.toByteArray();
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || haystack.length < needle.length) return false;
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) continue outer;
            }
            return true;
        }
        return false;
    }
}
