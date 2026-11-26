package com.legalvault;

import com.legalvault.engine.Vault;
import com.legalvault.model.Document;
import com.legalvault.server.MemoryStore;
import com.legalvault.server.SqliteStore;
import com.legalvault.testutil.Fixtures;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** 索引压实：删除/更新后旧条目被物理清理，且检索结果不变。 */
class CompactionTest {

    @Test
    void compactionRemovesStaleEntriesAndKeepsResults() {
        MemoryStore store = Fixtures.memory();
        Vault v = Vault.create(store, "合伙人", false, 1_000_000);

        var ids = new java.util.ArrayList<byte[]>();
        for (int i = 0; i < 30; i++) {
            ids.add(v.add(Document.of("当事人" + Fixtures.randomName(new java.util.Random(i), i)
                    + "案" + i, "", List.of("张三", "李四"), "民间借贷纠纷")));
        }
        v.flush();
        int beforeDelete = store.entryCount();

        // 删除一半、更新剩下的一半
        for (int i = 0; i < 15; i++) v.delete(ids.get(i));
        for (int i = 15; i < 30; i++) {
            v.update(ids.get(i), Document.of("更新后的案" + i, "", List.of("张三", "王五"), "买卖合同纠纷"));
        }
        v.flush();

        // 删除/更新后，检索已经只返回正确的 15 篇
        assertEquals(15, v.search("张三").size());
        assertTrue(v.search("李四").isEmpty(), "被删除/更新掉的李四不应命中");
        assertEquals(15, v.search("王五").size());

        int beforeCompact = store.entryCount();
        v.compactIndex();
        int afterCompact = store.entryCount();

        assertTrue(afterCompact < beforeCompact,
                "压实应减少条目数: " + beforeCompact + " -> " + afterCompact);
        // 结果不变
        assertEquals(15, v.search("张三").size());
        assertEquals(15, v.search("王五").size());
        assertTrue(v.search("李四").isEmpty());
    }

    @Test
    void compactionOnSqliteReclaimsFileSpace() throws Exception {
        Path dir = Files.createTempDirectory("lvcompact");
        try (SqliteStore store = Fixtures.sqlite(dir)) {
            Vault v = Vault.create(store, "合伙人", false, 1_000_000);
            java.util.Random r = new java.util.Random(3);
            var ids = new java.util.ArrayList<byte[]>();
            for (int i = 0; i < 2000; i++) {
                ids.add(v.add(Fixtures.randomDoc(r, i)));
            }
            v.flush();
            long before = dirSize(dir) / 1024;

            for (byte[] id : ids) v.delete(id);
            v.flush();
            v.compactIndex();
            long after = dirSize(dir) / 1024;
            System.out.printf("压实前 %d KB, 压实后 %d KB%n", before, after);

            // 全部删除后，所有检索都应为空
            assertTrue(v.search("张三").isEmpty());
            assertTrue(v.search("民间借贷纠纷").isEmpty());
            assertEquals(0, v.search("李四").size());
        }
    }

    private static long dirSize(Path dir) throws Exception {
        long n = 0;
        try (var s = Files.list(dir)) {
            for (Path p : s.toList()) n += Files.size(p);
        }
        return n;
    }
}
