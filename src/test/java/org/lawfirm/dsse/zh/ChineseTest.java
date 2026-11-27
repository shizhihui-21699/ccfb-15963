package org.lawfirm.dsse.zh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class ChineseTest {

    private static ChineseNormalizer normalizer;
    private static Segmenter segmenter;
    private static PinyinTable pinyin;
    private static TermExtractor extractor;

    @BeforeAll
    static void setUp() {
        normalizer = new ChineseNormalizer();
        segmenter = new Segmenter(new Lexicon());
        pinyin = new PinyinTable();
        extractor = new TermExtractor(normalizer, segmenter, pinyin);
    }

    @Test
    void traditionalBecomesSimplified() {
        assertEquals("张伟借款合同纠纷", normalizer.toSimplified("張偉借款合同糾紛"));
        assertEquals("买卖合同", normalizer.toSimplified("買賣合同"));
        // Phrase-level conversion beats character-level for 一坏/一坯 style pairs.
        assertFalse(normalizer.normalize("一目瞭然").contains("瞭"));
    }

    @Test
    void fullWidthAndCaseFolded() {
        assertEquals("abc 张伟", normalizer.normalize("ＡＢＣ　張偉"));
    }

    @Test
    void segmentationFindsWordsAndNames() {
        assertEquals(List.of("原告", "张伟", "被告"), segmenter.segmentHan("原告张伟被告"));
        // Out-of-vocabulary name is kept whole by the HMM pass.
        assertEquals(List.of("王小明"), segmenter.segmentHan("王小明"));
        assertEquals(List.of("北京市", "朝阳区", "人民法院"), segmenter.segmentHan("北京市朝阳区人民法院"));
    }

    @Test
    void pinyinIsTonelessAndSurnameAware() {
        assertEquals("zhang", pinyin.of('张'));
        assertEquals("wei", pinyin.of('伟'));
        // 单 as a surname is shàn, not dān.
        assertEquals("dan", pinyin.of('单'));
        assertEquals("shan", pinyin.ofSurname('单'));
        assertEquals("zhang|wei", pinyin.word("张伟"));
    }

    @Test
    void documentAndQueryTermsMeet() {
        Set<String> doc = extractor.documentTerms("原告张伟诉被告李娜借款合同纠纷");
        Set<String> q = extractor.queryGroups("张伟").get(0);
        // Matching is OR across a query word's terms (word, pinyin, bigrams), so at least one
        // query term must be present in the document.
        assertTrue(q.stream().anyMatch(doc::contains),
                "a document containing the name must share a term with its query group: " + q);
    }

    @Test
    void homophoneMatchesThroughPinyin() {
        Set<String> doc = extractor.documentTerms("张伟借款");
        Set<String> q = extractor.queryGroups("章薇").get(0);
        assertTrue(doc.contains("w:py:zhang|wei"));
        assertTrue(q.contains("w:py:zhang|wei"), "章薇 and 张伟 share the pinyin term");
    }

    @Test
    void queryGroupsAreAndedPerWord() {
        List<Set<String>> groups = extractor.queryGroups("张伟 借款");
        assertEquals(2, groups.size());
        assertTrue(groups.get(0).contains("w:zw:张伟"));
        assertTrue(groups.get(1).contains("w:zw:借款"));
    }

    @Test
    void emptyAndPunctuationOnlyInputs() {
        assertEquals("", normalizer.normalize("，。！？"));
        assertTrue(extractor.documentTerms("").isEmpty());
        assertTrue(extractor.queryGroups("   ").isEmpty());
    }

    @Test
    void mixedScriptSplitsCorrectly() {
        assertEquals(List.of("dvd", "租赁", "合同", "纠纷"), segmenter.segment("dvd租赁合同纠纷"));
    }

    @Test
    void lexiconAndReadingsLoaded() {
        assertNotNull(pinyin.of('的'));
        assertTrue(new Lexicon().size() > 50_000);
    }
}
