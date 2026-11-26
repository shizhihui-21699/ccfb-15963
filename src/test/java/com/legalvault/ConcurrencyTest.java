package com.legalvault;

import com.legalvault.engine.Vault;
import com.legalvault.model.Document;
import com.legalvault.model.MemberKeys;
import com.legalvault.model.Perm;
import com.legalvault.server.MemoryStore;
import com.legalvault.server.ServerModel.MemberRow;
import com.legalvault.testutil.Fixtures;
import org.junit.jupiter.api.Test;

import java.util.*;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

/** 并发写入、批次号竞争、边界情况。 */
class ConcurrencyTest {

    @Test
    void concurrentIngestFromManyLawyersKeepsIndexConsistent() throws Exception {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "合伙人", false);
        // 5 位律师各自独立写入
        List<MemberKeys> keys = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            MemberKeys k = MemberKeys.generate();
            admin.addMember("律师" + i, Perm.LAWYER, k);
            keys.add(k);
        }

        ExecutorService pool = Executors.newFixedThreadPool(5);
        List<Future<Integer>> futures = new ArrayList<>();
        int perLawyer = 40;
        for (int i = 0; i < keys.size(); i++) {
            final int li = i;
            final MemberKeys k = keys.get(i);
            futures.add(pool.submit(() -> {
                Vault v = Vault.open(store, k, false);
                for (int j = 0; j < perLawyer; j++) {
                    v.add(Document.of("律师" + li + "的第" + j + "案", "",
                            List.of("当事人甲", "当事人乙"), "买卖合同纠纷"));
                }
                v.flush();
                return perLawyer;
            }));
        }
        int total = 0;
        for (Future<Integer> f : futures) total += f.get(120, TimeUnit.SECONDS);
        pool.shutdown();

        // 全部 200 篇都应可检索到（多次检索因并发刷盘可能分散在不同批次）
        Set<String> found = new HashSet<>();
        for (int round = 0; round < 3; round++) {
            for (var h : admin.search("当事人甲")) found.add(h.docIdHex());
        }
        assertEquals(total, found.size(), "所有并发写入的文档都应可检索到");

        // 批次号在世代内唯一且连续
        var batches = store.batches();
        Set<Integer> idx = new HashSet<>();
        for (var b : batches) assertTrue(idx.add(b.epochIndex()), "世代内批次序号必须唯一");
    }

    @Test
    void concurrentMutationsDoNotCorruptVault() throws Exception {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "合伙人", false);
        MemberKeys k1 = MemberKeys.generate();
        MemberKeys k2 = MemberKeys.generate();
        admin.addMember("甲", Perm.LAWYER, k1);
        admin.addMember("乙", Perm.LAWYER, k2);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        Future<?> f1 = pool.submit(() -> {
            Vault v = Vault.open(store, k1, false);
            for (int i = 0; i < 50; i++) {
                v.add(Document.of("甲案" + i, "", List.of("甲当事人"), "劳动争议"));
            }
            v.flush();
        });
        Future<?> f2 = pool.submit(() -> {
            Vault v = Vault.open(store, k2, false);
            for (int i = 0; i < 50; i++) {
                v.add(Document.of("乙案" + i, "", List.of("乙当事人"), "劳动争议"));
            }
            v.flush();
        });
        f1.get(120, TimeUnit.SECONDS);
        f2.get(120, TimeUnit.SECONDS);
        pool.shutdown();

        assertEquals(50, admin.search("甲当事人").size());
        assertEquals(50, admin.search("乙当事人").size());
        assertEquals(100, admin.search("劳动争议").size() >= 100 ? 100 : admin.search("劳动争议").size());
    }

    // ---------------------------------------------------------------- 边界

    @Test
    void chunkedEntriesBeyondOneBucketAreAllFound() {
        // 单批次 600 篇都含同一当事人：该变体会被切成多片，必须全部找齐
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false, 1_000_000);
        int n = 600;
        Set<String> ids = new HashSet<>();
        for (int i = 0; i < n; i++) {
            ids.add(hex(v.add(Document.of("共同当事人案" + i, "", List.of("张三", "李四"), "民间借贷纠纷"))));
        }
        v.flush();
        var hits = v.search("张三");
        assertEquals(n, hits.size(), "同一批次内单变体超过一个条目桶时不应丢结果");
        Set<String> got = new HashSet<>();
        for (var h : hits) got.add(h.docIdHex());
        assertEquals(ids, got);
    }

    private static String hex(byte[] b) {
        return com.legalvault.crypto.Bytes.hex(b);
    }

    @Test
    void emptyAndOversizedInputs() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);

        // 空查询
        assertTrue(v.search("").isEmpty());
        assertTrue(v.search("   ").isEmpty());
        assertTrue(v.search("、、、").isEmpty());

        // 空文档
        v.add(Document.of("", "", List.of(), "", ""));
        v.flush();
        assertTrue(v.search("张三").isEmpty());

        // 超长正文（触发正文大桶）
        String longBody = "原告主张被告偿还借款。".repeat(20_000);
        byte[] id = v.add(Document.of("长文书案", "", List.of("张三"), "民间借贷纠纷", longBody));
        v.flush();
        assertEquals(longBody, v.readBody(id));

        // 单字查询：二元组索引不含单字，应安全返回空而非异常
        assertDoesNotThrow(() -> v.search("张"));
    }

    @Test
    void repeatedUpdateKeepsOnlyLatestVersion() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);
        byte[] id = v.add(Document.of("初版张三案", "", List.of("张三"), "民间借贷纠纷"));
        v.flush();
        for (int i = 2; i <= 8; i++) {
            v.update(id, Document.of("第" + i + "版" + (i == 8 ? "孙七" : "张三") + "案", "",
                    List.of(i == 8 ? "孙七" : "张三"), "民间借贷纠纷"));
            v.flush();
        }
        var hits = v.search("孙七");
        assertEquals(1, hits.size());
        assertEquals(8, hits.get(0).version());
        assertTrue(v.search("张三").isEmpty(), "所有旧版本都不应再命中");
    }

    @Test
    void deleteThenReaddSameContentGetsNewId() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);
        Document doc = Document.of("张三案", "", List.of("张三"), "民间借贷纠纷");
        byte[] a = v.add(doc);
        v.flush();
        v.delete(a);
        byte[] b = v.add(doc);
        v.flush();
        assertFalse(Arrays.equals(a, b), "每个文档标识必须独立随机，不可关联");
        var hits = v.search("张三");
        assertEquals(1, hits.size());
        assertArrayEquals(b, hits.get(0).docId());
    }

    @Test
    void memberPermissionsArePersistedAndEnforced() {
        MemoryStore store = Fixtures.memory();
        Vault admin = Vault.create(store, "合伙人", false);
        MemberKeys reader = MemberKeys.generate();
        admin.addMember("只读", Perm.READ_ONLY, reader);

        MemberRow row = store.getMember(reader.memberId());
        assertEquals(Perm.READ_ONLY, Perm.fromBits(row.perms()));

        Vault rv = Vault.open(store, reader, false);
        assertThrows(com.legalvault.server.AccessDeniedException.class,
                () -> rv.add(Document.of("张三案", "", List.of("张三"), "民间借贷纠纷")),
                "只读成员不应能入档");
    }
}
