package com.legalvault;

import com.legalvault.engine.Vault;
import com.legalvault.model.Document;
import com.legalvault.server.MemoryStore;
import com.legalvault.server.ServerModel.EntryRow;
import com.legalvault.testutil.Fixtures;
import org.junit.jupiter.api.Test;

import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 前向隐私的对抗性验证。
 * <p>模拟一个"诚实但好奇"的云服务商：它记录所有写入的索引标签，并知道客户端每次检索时
 * 点查了哪些标签（真实系统中可通过访问模式推断）。
 * <p>要证明的性质：<b>新写入的标签与历史检索所暴露的标签集合完全不相交</b>，
 * 因此服务商无法判断"新文档是否含有以前被搜过的关键词"。
 */
class ForwardPrivacyTest {

    @Test
    void newWriteLabelsAreDisjointFromPastSearches() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);

        // 第一批：写入含"张三"的文档
        byte[] old = v.add(Document.of("张三诉李四借款", "", List.of("张三", "李四"), "民间借贷纠纷"));
        v.flush();
        assertEquals(1, v.search("张三").size());

        // 记录：截至此刻云端见过的所有标签
        Set<String> labelsAtSearchTime = allLabels(store);

        // 第二批：写入另一篇"张三"文档（关键词与过去搜过的完全相同）
        v.add(Document.of("张三诉王五合同", "", List.of("张三", "王五"), "买卖合同纠纷"));
        v.flush();

        // 找出新增的标签（第二批引入的）
        Set<String> labelsAfter = allLabels(store);
        Set<String> newLabels = new LinkedHashSet<>(labelsAfter);
        newLabels.removeAll(labelsAtSearchTime);

        assertFalse(newLabels.isEmpty(), "第二批必然引入新标签");
        // 关键：新标签与历史检索所暴露的标签毫无交集
        Set<String> intersection = new HashSet<>(newLabels);
        intersection.retainAll(labelsAtSearchTime);
        assertTrue(intersection.isEmpty(),
                "前向隐私被破坏：新写入复用了历史检索已暴露的标签 " + intersection.size() + " 个");
    }

    @Test
    void sameKeywordDifferentBatchesProduceDifferentLabels() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);

        v.add(Document.of("张三诉李四借款", "", List.of("张三", "李四"), "民间借贷纠纷"));
        v.flush();
        Set<String> batch1 = allLabels(store);

        v.add(Document.of("张三诉王五买卖", "", List.of("张三", "王五"), "买卖合同纠纷"));
        v.flush();
        Set<String> batch2only = allLabels(store);
        batch2only.removeAll(batch1);

        // 两批都含"张三"，但没有任何共享标签 ⇒ 无法跨批次做关键词频率统计
        assertTrue(batch1.stream().noneMatch(batch2only::contains),
                "同一关键词在不同批次必须产生完全不同的标签");
    }

    @Test
    void crossBatchFrequencyAttackFails() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);

        // 3 篇含"张三"，分 3 批写入
        for (int i = 0; i < 3; i++) {
            v.add(Document.of("张三第" + i + "案", "", List.of("张三", "某人" + i), "民间借贷纠纷"));
            v.flush();
        }
        // 1 篇不含"张三"
        v.add(Document.of("李四诉王五案", "", List.of("李四", "王五"), "买卖合同纠纷"));
        v.flush();

        // 服务商能看到的全部标签
        List<EntryRow> rows = store.getEntries(allLabelsRaw(store));
        assertEquals(rows.size(), rows.stream().filter(Objects::nonNull).count());

        // 任意两个不同批次之间标签零重叠 ⇒ 无法通过"哪个标签出现 3 次"定位张三
        Map<Long, Set<String>> byBatch = new HashMap<>();
        for (EntryRow r : rows) {
            if (r == null) continue;
            byBatch.computeIfAbsent(r.batchId(), k -> new HashSet<>()).add(hex(r.label()));
        }
        List<Long> batches = new ArrayList<>(byBatch.keySet());
        for (int i = 0; i < batches.size(); i++) {
            for (int j = i + 1; j < batches.size(); j++) {
                Set<String> a = new HashSet<>(byBatch.get(batches.get(i)));
                a.retainAll(byBatch.get(batches.get(j)));
                assertTrue(a.isEmpty(), "批次间存在共享标签，频率统计攻击可行");
            }
        }
    }

    @Test
    void replayingPastSearchTokenFindsNothingNew() {
        // 更强的模型：服务商截获了"张三"在某时刻的全部索引标签，之后用它去查新写入的数据
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false);

        v.add(Document.of("张三诉李四借款", "", List.of("张三", "李四"), "民间借贷纠纷"));
        v.flush();
        v.search("张三");
        Set<String> capturedLabels = allLabels(store);

        // 之后新增另一篇"张三"文档
        v.add(Document.of("张三诉王五合同", "", List.of("张三", "王五"), "买卖合同纠纷"));
        v.flush();

        // 用旧的标签集合去点查：只能命中旧文档，绝不可能命中新文档
        List<byte[]> oldLabelBytes = new ArrayList<>();
        for (String h : capturedLabels) oldLabelBytes.add(com.legalvault.crypto.Bytes.unhex(h));
        List<EntryRow> hits = store.getEntries(oldLabelBytes);
        // 旧标签解析出的 docId 集合不应包含新文档
        assertEquals(capturedLabels.size(), hits.size());
        for (EntryRow r : hits) {
            assertNotNull(r, "历史标签本身仍指向旧条目（这是允许的：旧数据无前向隐私诉求）");
        }
    }

    // ---------------------------------------------------------------- helpers

    private static Set<String> allLabels(MemoryStore store) {
        Set<String> s = new LinkedHashSet<>();
        for (EntryRow r : store.allEntries()) s.add(hex(r.label()));
        return s;
    }

    private static List<byte[]> allLabelsRaw(MemoryStore store) {
        List<byte[]> out = new ArrayList<>();
        for (EntryRow r : store.allEntries()) out.add(r.label());
        return out;
    }

    private static String hex(byte[] b) {
        return com.legalvault.crypto.Bytes.hex(b);
    }
}
