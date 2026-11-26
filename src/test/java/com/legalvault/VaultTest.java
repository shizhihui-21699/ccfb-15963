package com.legalvault;

import com.legalvault.engine.Vault;
import com.legalvault.model.*;
import com.legalvault.server.*;
import com.legalvault.server.ServerModel.*;
import com.legalvault.testutil.Fixtures;
import org.junit.jupiter.api.Test;

import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/** 端到端：检索、删除/更新失效、多人共享、SQLite 持久化。 */
class VaultTest {

    @Test
    void addThenSearchByPartyAndCause() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "首席合伙人", false);

        byte[] a = v.add(Document.of("张三诉李四民间借贷纠纷", "（2023）京0101民初100号", List.of("张三", "李四"), "民间借贷纠纷"));
        byte[] b = v.add(Document.of("王五诉赵六离婚纠纷", "（2022）京0102民初200号", List.of("王五", "赵六"), "离婚纠纷"));
        v.flush();

        assertEquals(Set.of(hex(a)), hexSet(v.search("张三")));
        assertEquals(Set.of(hex(b)), hexSet(v.search("赵六")));
        assertEquals(Set.of(hex(a)), hexSet(v.search("民间借贷纠纷")));
        assertTrue(v.search("不存在的人").isEmpty());
        // 多词与
        assertEquals(Set.of(hex(a)), hexSet(v.search("张三 民间借贷")));
        assertTrue(v.search("张三 离婚").isEmpty());
    }

    @Test
    void searchIsCaseAndVariantInsensitive() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);
        byte[] id = v.add(Document.of("臺灣臺北地方法院民事判決", "（2021）台民初5号",
                List.of("陳大文", "林小美"), "損害賠償"));
        v.flush();

        assertFalse(v.search("陳大文").isEmpty(), "繁体查询应命中");
        assertFalse(v.search("陈大文").isEmpty(), "简体查询应命中繁体文档");
        assertFalse(v.search("损害赔偿").isEmpty(), "简繁应互通");
        assertFalse(v.search("陈大文").isEmpty());
    }

    @Test
    void homophoneNameSearch() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);
        byte[] id = v.add(Document.of("张三诉王五案", "", List.of("张三", "王五"), "合同纠纷"));
        v.flush();

        assertFalse(v.search("张三").isEmpty());
        // 同音不同字：章叁
        assertEquals(Set.of(hex(id)), hexSet(v.search("章叁")), "同音姓名应命中");
        // 非同一人不应命中
        assertTrue(v.search("李四").isEmpty());
    }

    @Test
    void updateInvalidatesOldVersion() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);
        byte[] id = v.add(Document.of("张三诉李四借款", "", List.of("张三", "李四"), "民间借贷纠纷"));
        v.flush();
        assertEquals(1, v.search("张三").size());

        v.update(id, Document.of("张三与孙七借款合同纠纷（变更）", "", List.of("张三", "孙七"), "民间借贷纠纷"));
        v.flush();

        List<SearchHit> after = v.search("张三");
        assertEquals(1, after.size());
        assertEquals(2, after.get(0).version());
        assertTrue(after.get(0).parties().contains("孙七"));
        assertFalse(after.get(0).parties().contains("李四"));
        // 旧当事人李四在全部字段中都已消失，不应再命中该文档
        assertTrue(v.search("李四").isEmpty(), "更新后旧当事人不应再生效");
        // 新当事人可命中
        assertEquals(1, v.search("孙七").size());
    }

    @Test
    void deleteRemovesFromResultsForever() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);
        byte[] id = v.add(Document.of("张三诉李四借款", "", List.of("张三", "李四"), "民间借贷纠纷"));
        v.flush();
        assertEquals(1, v.search("张三").size());

        v.delete(id);
        assertTrue(v.search("张三").isEmpty(), "删除后不应再被搜出");
        assertTrue(v.search("民间借贷纠纷").isEmpty());
        // 重复删除是幂等的
        assertDoesNotThrow(() -> v.delete(id));
    }

    @Test
    void manyDocsAndIncrementalFlush() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false, 50);
        List<Document> corpus = Fixtures.corpus(240, 7);
        Map<String, byte[]> ids = new LinkedHashMap<>();
        for (Document d : corpus) ids.put(d.title(), v.add(d));
        v.flush();
        assertEquals(5, store.batches().size(), "240 篇 / 每批 50 篇 = 5 批");

        // 任取一篇按当事人检索
        Document sample = corpus.get(123);
        String party = sample.parties().get(0);
        List<SearchHit> hits = v.search(party);
        assertFalse(hits.isEmpty());
        assertTrue(hits.stream().anyMatch(h -> Arrays.equals(h.docId(), ids.get(sample.title()))));
    }

    @Test
    void membersShareSearchAndIngest() {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "首席合伙人", false);
        admin.add(Document.of("张三诉李四借款", "", List.of("张三", "李四"), "民间借贷纠纷"));
        admin.flush();

        MemberKeys k2 = MemberKeys.generate();
        admin.addMember("王律师", Perm.LAWYER, k2);
        Vault v2 = Vault.open(store, k2, false);

        // 新成员能搜到管理员写入的文档
        assertEquals(1, v2.search("张三").size());
        // 新成员也能入档，且管理员能搜到
        v2.add(Document.of("周八诉吴九租赁", "", List.of("周八", "吴九"), "房屋租赁合同纠纷"));
        v2.flush();
        assertEquals(1, admin.search("周八").size());
        assertEquals(1, v2.search("周八").size());
    }

    @Test
    void revokedMemberLosesNewData() {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "首席合伙人", false);
        admin.add(Document.of("张三诉李四借款", "", List.of("张三", "李四"), "民间借贷纠纷"));
        admin.flush();

        MemberKeys k2 = MemberKeys.generate();
        admin.addMember("离职律师", Perm.LAWYER, k2);
        byte[] memberId = k2.memberId();

        // 吊销并轮换
        int newEpoch = admin.revokeMember(memberId);
        assertTrue(newEpoch > 0);

        // 管理员写入新世代数据
        admin.add(Document.of("冯十诉陈一侵权", "", List.of("冯十", "陈一"), "名誉权纠纷"));
        admin.flush();

        // 被吊销者无法再打开（成员记录 revoked）
        assertThrows(AccessDeniedException.class, () -> Vault.open(store, k2, false));
    }

    @Test
    void sqliteRoundTripAndPersistence() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("lv");
        byte[] id;
        MemberKeys k2;
        try (SqliteStore store = Fixtures.sqlite(dir)) {
            Vault v = Vault.create(store, "合伙人", false);
            id = v.add(Document.of("张三诉李四借款", "（2023）京0101民初1号",
                    List.of("张三", "李四"), "民间借贷纠纷", "原告张三诉称……"));
            v.flush();
            k2 = MemberKeys.generate();
            v.addMember("李律师", Perm.READ_ONLY, k2);
            assertEquals(1, v.search("张三").size());
            assertEquals("原告张三诉称……", v.readBody(id));
        }

        // 重新打开：数据仍在，且第二位律师可独立打开
        try (SqliteStore store = Fixtures.sqlite(dir)) {
            Vault v = Vault.open(store, k2, false);
            assertEquals(1, v.search("张三").size());
            assertEquals("原告张三诉称……", v.readBody(id));
            // 云端看不到明文
            assertFalse(storeContainsPlaintext(dir, "张三"));
            assertFalse(storeContainsPlaintext(dir, "民间借贷"));
        }
    }

    @Test
    void cloudSeesNoPlaintextKeywords() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("lv");
        try (SqliteStore store = Fixtures.sqlite(dir)) {
            Vault v = Vault.create(store, "合伙人", false);
            v.add(Document.of("张三诉李四民间借贷纠纷", "（2023）京0101民初100号",
                    List.of("张三", "李四"), "民间借贷纠纷", "原告张三主张被告李四偿还借款。"));
            v.flush();
            v.search("张三");
        }
        String blob = readAll(dir.resolve("cloud.db"));
        assertFalse(blob.contains("张三"), "云端不得出现当事人明文");
        assertFalse(blob.contains("民间借贷"), "云端不得出现案由明文");
        assertFalse(blob.contains("2023"), "云端不得出现案号明文");
    }

    @Test
    void searchAfterReopenWithoutMasterKey() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("lv");
        MemberKeys k2;
        try (SqliteStore store = Fixtures.sqlite(dir)) {
            Vault admin = Vault.create(store, "合伙人", false);
            admin.add(Document.of("张三诉李四借款", "", List.of("张三", "李四"), "民间借贷纠纷"));
            admin.flush();
            k2 = MemberKeys.generate();
            admin.addMember("检索律师", Perm.READ_ONLY, k2);
        }
        // 只有成员私钥，没有主密钥，也能恢复并检索
        try (SqliteStore store = Fixtures.sqlite(dir)) {
            Vault v = Vault.open(store, k2, false);
            assertEquals(1, v.search("张三").size());
        }
    }

    // ---------------------------------------------------------------- helpers

    private static String hex(byte[] b) {
        return com.legalvault.crypto.Bytes.hex(b);
    }

    private static Set<String> hexSet(List<SearchHit> hits) {
        Set<String> s = new HashSet<>();
        for (SearchHit h : hits) s.add(h.docIdHex());
        return s;
    }

    /** 在云端库文件（含 WAL）的原始字节里查找明文，模拟"服务商直接读盘"。 */
    private static boolean storeContainsPlaintext(java.nio.file.Path dir, String needle) {
        try (var files = java.nio.file.Files.list(dir)) {
            for (java.nio.file.Path p : files.toList()) {
                byte[] raw = java.nio.file.Files.readAllBytes(p);
                if (new String(raw, java.nio.charset.StandardCharsets.ISO_8859_1)
                        .contains(new String(needle.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                                java.nio.charset.StandardCharsets.ISO_8859_1))) {
                    return true;
                }
            }
        } catch (Exception ignore) { }
        return false;
    }

    private static String readAll(java.nio.file.Path base) {
        StringBuilder sb = new StringBuilder();
        java.nio.file.Path dir = base.getParent();
        try (var files = java.nio.file.Files.list(dir)) {
            for (java.nio.file.Path p : files.toList()) {
                if (!p.toString().contains("cloud.db")) continue;
                sb.append(new String(java.nio.file.Files.readAllBytes(p),
                        java.nio.charset.StandardCharsets.ISO_8859_1));
            }
        } catch (Exception ignore) { }
        return sb.toString();
    }
}
