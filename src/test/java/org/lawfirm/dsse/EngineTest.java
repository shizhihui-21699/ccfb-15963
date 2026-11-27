package org.lawfirm.dsse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class EngineTest {

    private static TermExtractorCache cache;

    @BeforeAll
    static void setUp() {
        cache = new TermExtractorCache();
    }

    private static CaseDocument doc(String id, String title, String body, String... parties) {
        return new CaseDocument(id, title, body, Set.of(parties));
    }

    private static SearchableEngine newEngine() {
        FirmKeys keys = FirmKeys.generate();
        return new SearchableEngine(keys, new Server(keys), new ClientState(), cache.extractor());
    }

    @Test
    void indexAndExactPersonSearch() {
        SearchableEngine e = newEngine();
        e.index(doc("d1", "民间借贷纠纷", "原告张伟诉被告李娜，借款合同纠纷", "张伟", "李娜"));
        e.index(doc("d2", "房屋买卖纠纷", "原告王芳与被告陈强，房屋买卖合同纠纷", "王芳", "陈强"));

        List<CaseDocument> r = e.search("张伟", 10);
        assertEquals(1, r.size());
        assertEquals("d1", r.get(0).docId());
    }

    @Test
    void traditionalSimplifiedAndHomophone() {
        SearchableEngine e = newEngine();
        e.index(doc("d1", "借款合同糾紛", "原告張偉訴被告李娜", "張偉", "李娜"));

        assertEquals(Set.of("d1"), ids(e.search("张伟", 10)));
        assertEquals(Set.of("d1"), ids(e.search("張偉", 10)));
        assertEquals(Set.of("d1"), ids(e.search("借款合同纠纷", 10)));
        // 章薇 is a homophone of 张伟 (zhāng wēi) and should still match through pinyin.
        assertEquals(Set.of("d1"), ids(e.search("章薇", 10)));
    }

    @Test
    void andSemanticsAcrossWords() {
        SearchableEngine e = newEngine();
        e.index(doc("d1", "合同", "张伟借款", "张伟"));
        e.index(doc("d2", "合同", "张伟离婚", "张伟"));
        e.index(doc("d3", "合同", "李娜借款", "李娜"));

        assertEquals(Set.of("d1"), ids(e.search("张伟 借款", 10)));
        assertEquals(Set.of("d1", "d2"), ids(e.search("张伟", 10)));
        assertEquals(Set.of("d1", "d3"), ids(e.search("借款", 10)));
    }

    @Test
    void deleteRemovesFromResults() {
        SearchableEngine e = newEngine();
        e.index(doc("d1", "合同", "张伟借款", "张伟"));
        e.index(doc("d2", "合同", "张伟借款", "张伟"));
        assertEquals(Set.of("d1", "d2"), ids(e.search("张伟", 10)));

        e.delete("d1");
        assertEquals(Set.of("d2"), ids(e.search("张伟", 10)));
        assertEquals(Set.of(), ids(e.search("d1-never", 10)));
    }

    @Test
    void modifyReplacesOldTerms() {
        SearchableEngine e = newEngine();
        e.index(doc("d1", "合同", "张伟借款纠纷", "张伟"));
        assertEquals(Set.of("d1"), ids(e.search("张伟", 10)));

        e.modify(doc("d1", "合同", "李娜离婚纠纷", "李娜"));
        assertEquals(Set.of(), ids(e.search("张伟", 10)));
        assertEquals(Set.of("d1"), ids(e.search("李娜", 10)));
    }

    @Test
    void stateStaysSmall() {
        SearchableEngine e = newEngine();
        for (int i = 0; i < 50; i++) {
            e.index(doc("d" + i, "借款合同纠纷", "张伟起诉借款人第" + i + "号", "张伟"));
        }
        // Client state is per term, not per document.
        assertTrue(e.clientState().toBytes().length < 100_000,
                "client state should be small, was " + e.clientState().toBytes().length);
        assertEquals(50, e.search("张伟", 100).size());
    }

    private static Set<String> ids(List<CaseDocument> docs) {
        return docs.stream().map(CaseDocument::docId).collect(java.util.stream.Collectors.toSet());
    }

    /** Term extractor is expensive to build; share it across tests. */
    static final class TermExtractorCache {
        private final org.lawfirm.dsse.zh.TermExtractor extractor =
                org.lawfirm.dsse.zh.TermExtractor.createDefault();

        org.lawfirm.dsse.zh.TermExtractor extractor() {
            return extractor;
        }
    }
}
