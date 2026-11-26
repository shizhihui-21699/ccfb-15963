package com.legalvault;

import com.legalvault.engine.Vault;
import com.legalvault.model.Document;
import com.legalvault.server.SqliteStore;
import com.legalvault.server.ServerModel.Stats;
import com.legalvault.testutil.Fixtures;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 长期演进基准：反复更新 + 删除后，索引持续膨胀，压实后回落，且检索结果始终正确。
 * 对应需求"几十万份文档的索引要能增量更新"在时间维度上的那一面。
 */
@Tag("scale")
class ChurnTest {

    @Test
    void repeatedUpdateThenCompact() throws Exception {
        Path dir = Files.createTempDirectory("lvchurn");
        int n = 30_000;
        try (SqliteStore store = Fixtures.sqlite(dir)) {
            Vault v = Vault.create(store, "合伙人", false, 2_000);
            List<Document> corpus = Fixtures.corpus(n, 11);
            List<byte[]> ids = new ArrayList<>();
            for (Document d : corpus) ids.add(v.add(d));
            v.flush();

            Stats base = store.stats();
            System.out.printf("初始: 文档=%d 条目=%d 库=%dMB%n", base.docs(), base.entries(), mb(dir));

            // 每篇更新 3 次，并删除 1/10
            Random r = new Random(5);
            for (int round = 0; round < 3; round++) {
                for (int i = 0; i < ids.size(); i++) {
                    if (i % 10 == 0) continue;
                    Document d = corpus.get(i);
                    v.update(ids.get(i), new Document(d.title() + "-v" + (round + 2), d.caseNo(),
                            d.parties(), d.cause(), d.body() + " 变更" + round, null));
                }
                v.flush();
            }
            for (int i = 0; i < ids.size(); i += 10) v.delete(ids.get(i));
            v.flush();

            Stats grown = store.stats();
            System.out.printf("反复更新后: 文档=%d 条目=%d 库=%dMB%n", grown.docs(), grown.entries(), mb(dir));

            // 正确性：未删除的应可检索，删除的不应出现
            Document sample = corpus.get(1);
            var hits = v.search(sample.parties().get(0));
            assertFalse(hits.isEmpty());
            var deletedDoc = corpus.get(0);
            // 被删文档的稳定特征：标题唯一，用它确认不再出现
            assertTrue(v.search(deletedDoc.title().substring(0, 6)).stream()
                    .noneMatch(h -> h.title().equals(deletedDoc.title())));

            long t0 = System.nanoTime();
            long batch = v.compactIndex();
            long ms = (System.nanoTime() - t0) / 1_000_000;
            assertTrue(batch >= 0);

            Stats compacted = store.stats();
            System.out.printf("压实后: 文档=%d 条目=%d 库=%dMB (耗时 %dms)%n",
                    compacted.docs(), compacted.entries(), mb(dir), ms);

            assertTrue(compacted.entries() < grown.entries(),
                    "压实应减少条目: " + grown.entries() + " -> " + compacted.entries());
            // 压实后结果仍正确
            assertFalse(v.search(corpus.get(1).parties().get(0)).isEmpty());
            assertTrue(v.search(deletedDoc.title().substring(0, 6)).stream()
                    .noneMatch(h -> h.title().equals(deletedDoc.title())));
        }
    }

    private static long mb(Path dir) throws Exception {
        long n = 0;
        try (var s = Files.list(dir)) {
            for (Path p : s.toList()) n += Files.size(p);
        }
        return n / (1024 * 1024);
    }
}
