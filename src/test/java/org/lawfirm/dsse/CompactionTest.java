package org.lawfirm.dsse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Modify/delete churn is bounded by compaction, and compaction never changes the answer. */
class CompactionTest {

    private static final org.lawfirm.dsse.zh.TermExtractor EXTRACTOR =
            org.lawfirm.dsse.zh.TermExtractor.createDefault();

    private static SearchableEngine engine() {
        FirmKeys keys = FirmKeys.generate();
        return new SearchableEngine(keys, new Server(keys), new ClientState(), EXTRACTOR);
    }

    private static CaseDocument doc(String id, String body) {
        return new CaseDocument(id, "title", body, Set.of());
    }

    @Test
    void repeatedModifyIsCompactedBackDown() {
        SearchableEngine e = engine();
        e.index(doc("d1", "张伟 借款"));
        int afterIndex = e.indexSize();

        for (int i = 0; i < 20; i++) {
            e.modify(doc("d1", i % 2 == 0 ? "张伟 借款" : "张伟 还款"));
            e.search("张伟", 10);
        }
        int beforeCompact = e.indexSize();
        assertTrue(beforeCompact > afterIndex, "churn should have grown the index");

        // Compact every term the document touched.
        for (String t : e.clientState().terms()) {
            e.compact(t);
        }
        int afterCompact = e.indexSize();
        assertTrue(afterCompact <= beforeCompact, "compaction must not grow the index");
        // And the live set is unchanged.
        assertEquals(Set.of("d1"), ids(e.search("张伟", 10)));
    }

    @Test
    void compactionAfterDeletesRemovesEverythingForTheTerm() {
        SearchableEngine e = engine();
        e.index(doc("d1", "张伟 借款"));
        e.index(doc("d2", "张伟 借款"));
        assertEquals(2, e.search("张伟", 10).size());
        e.delete("d1");
        e.delete("d2");
        assertEquals(0, e.search("张伟", 10).size());

        int removed = 0;
        for (String t : List.copyOf(e.clientState().terms())) {
            removed += e.compact(t);
        }
        assertEquals(0, e.search("张伟", 10).size());
    }

    @Test
    void compactionKeepsModifySemantics() {
        SearchableEngine e = engine();
        e.index(doc("d1", "张伟 借款"));
        e.modify(doc("d1", "李娜 借款"));
        assertEquals(0, e.search("张伟", 10).size());
        for (String t : List.copyOf(e.clientState().terms())) {
            e.compact(t);
        }
        assertEquals(0, e.search("张伟", 10).size(), "old keyword must stay dead after compaction");
        assertEquals(Set.of("d1"), ids(e.search("李娜", 10)));
    }

    private static Set<String> ids(List<CaseDocument> docs) {
        return docs.stream().map(CaseDocument::docId).collect(java.util.stream.Collectors.toSet());
    }
}
