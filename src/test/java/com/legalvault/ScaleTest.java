package com.legalvault;

import com.legalvault.engine.Vault;
import com.legalvault.model.Document;
import com.legalvault.model.SearchHit;
import com.legalvault.server.SqliteStore;
import com.legalvault.testutil.Fixtures;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 规模基准：验证十几万份文档下的增量写入与检索时延。
 * 用 {@code gradle scaleTest} 运行（默认测试会跳过）。
 */
@Tag("scale")
class ScaleTest {
    private static final int N = Integer.parseInt(System.getProperty("scale.docs", "120000"));

    @Test
    void hundredThousandDocs() throws Exception {
        Path dir = Files.createTempDirectory("lvscale");
        long t0 = System.nanoTime();
        List<Document> corpus = Fixtures.corpus(N, 42);

        Vault v;
        long ingestMs;
        try (SqliteStore store = Fixtures.sqlite(dir)) {
            v = Vault.create(store, "合伙人", false, 2_000);
            long start = System.nanoTime();
            for (Document d : corpus) v.add(d);
            v.flush();
            ingestMs = (System.nanoTime() - start) / 1_000_000;
            System.out.printf("入档 %d 篇: %d ms (%.0f 篇/秒)%n", N, ingestMs, N * 1000.0 / ingestMs);

            var stats = store.stats();
            System.out.printf("云端: 批次=%d, 条目=%d, 文档=%d%n", stats.batches(), stats.entries(), stats.docs());
            assertEquals(N, stats.docs());
        }

        // 重新打开后检索
        try (SqliteStore store = Fixtures.sqlite(dir)) {
            Vault v2 = Vault.open(store, v.keys(), false, 2_000);
            // 注入主密钥以便复用（open 不带主密钥）
            long total = 0;
            int queries = 20;
            Random r = new Random(1);
            long worst = 0;
            for (int i = 0; i < queries; i++) {
                Document d = corpus.get(r.nextInt(N));
                String q = d.parties().get(0);
                long s = System.nanoTime();
                List<SearchHit> hits = v2.search(q);
                long ms = (System.nanoTime() - s) / 1_000_000;
                total += ms;
                worst = Math.max(worst, ms);
                assertFalse(hits.isEmpty(), "查询「" + q + "」应至少命中 1 篇");
            }
            System.out.printf("检索 %d 次: 平均 %d ms, 最慢 %d ms%n", queries, total / queries, worst);
            assertTrue(total / queries < 5_000, "平均检索时延过高");
        }

        long totalSec = (System.nanoTime() - t0) / 1_000_000_000L;
        System.out.printf("总耗时 %d s, 库文件 %d MB%n", totalSec, dirSize(dir) / (1024 * 1024));
    }

    private static long dirSize(Path dir) throws Exception {
        long n = 0;
        try (var s = Files.list(dir)) {
            for (Path p : s.toList()) n += Files.size(p);
        }
        return n;
    }
}
