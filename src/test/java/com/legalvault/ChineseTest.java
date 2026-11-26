package com.legalvault;

import com.legalvault.chinese.*;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** 中文归一化与检索键的单元测试。 */
class ChineseTest {

    @Test
    void normalizesTraditionalAndVariants() {
        assertEquals("台湾高等法院民事判决", TextNormalizer.normalize("臺灣高等法院民事判決"));
        assertEquals("里", TextNormalizer.normalize("裡"));
        assertEquals("里", TextNormalizer.normalize("裏"));
        assertEquals("峰", TextNormalizer.normalize("峯"));
        assertEquals("hello world 123", TextNormalizer.normalize("ＨＥＬＬＯ　ＷＯＲＬＤ　１２３"));
    }

    @Test
    void pinyinIgnoresToneAndHandlesPolyphonicSurnames() {
        assertEquals("zhangsan", Pinyin.of("张三"));
        assertEquals("chongqing", Pinyin.of("重庆"));
        assertEquals("shanmou", Pinyin.of("单某"));
        assertEquals("zengmou", Pinyin.of("曾某"));
        assertEquals("xiemou", Pinyin.of("解某"));
        assertEquals("qiumou", Pinyin.of("仇某"));
        // ICU 的 Latin-ASCII 把 ü 归一为 u：吕/鲁 落入同一键，正是同音检索的期望行为
        assertEquals("lumou", Pinyin.of("吕某"));
        assertEquals(Pinyin.of("吕某"), Pinyin.of("鲁某"));
        // 同音不同字
        assertEquals(Pinyin.of("张三"), Pinyin.of("章叁"));
        assertEquals(Pinyin.of("李四"), Pinyin.of("李肆"));
    }

    @Test
    void surnameDetection() {
        assertTrue(Surnames.isNameLike("张三"));
        assertTrue(Surnames.isNameLike("欧阳修"));
        assertTrue(Surnames.isNameLike("万俟卨"));
        assertFalse(Surnames.isNameLike("原告"));
        assertFalse(Surnames.isNameLike("民间借贷纠纷"));
    }

    @Test
    void segmentationUsesLegalDictionary() {
        // 索引以二元组为主；用于验证 jieba 用户词典确实生效
        var words = com.legalvault.chinese.Tokenizer.segment(TextNormalizer.normalize(
                "原告张三与被告李四民间借贷纠纷一案"));
        var texts = words.stream().map(com.legalvault.chinese.Tokenizer.Word::text).toList();
        assertTrue(texts.contains("民间借贷纠纷"), "应切出法律术语整词: " + texts);
        assertTrue(texts.contains("原告"));
        assertTrue(texts.contains("被告"));

        Set<String> v = new Keywords().variants(TextNormalizer.normalize(
                "原告张三与被告李四民间借贷纠纷一案"));
        // 二元组保证任意子串可召回
        assertTrue(v.contains("b|民间"));
        assertTrue(v.contains("b|借贷"));
        // 姓名拼音
        assertTrue(v.contains("p|zhangsan"));
    }

    @Test
    void queriesAndDocumentsAlign() {
        Keywords kw = new Keywords();
        String doc = TextNormalizer.normalize("原告张三诉被告李四机动车交通事故责任纠纷");
        Set<String> docVars = kw.variants(doc);
        for (String q : new String[] {"张三", "李四", "交通事故", "机动车", "责任纠纷", "章叁"}) {
            Set<String> qVars = kw.forTerm(q);
            boolean overlap = qVars.stream().anyMatch(docVars::contains);
            assertTrue(overlap, "查询「" + q + "」应能通过变体重叠召回到文档");
        }
    }

    @Test
    void caseNumberCompaction() {
        var nums = CaseNumbers.extract(TextNormalizer.normalize("（2023）京0101刑初123号"));
        assertEquals(1, nums.size());
        assertEquals("2023京0101刑初123号", nums.get(0));
    }

    @Test
    void verifierRejectsNonMatches() {
        var fields = java.util.List.of(TextNormalizer.normalize("原告张三与被告李四买卖合同纠纷"));
        assertTrue(Verifier.matches("张三", fields));
        assertTrue(Verifier.matches("章叁", fields), "同音应命中");
        assertFalse(Verifier.matches("王五", fields));
        assertFalse(Verifier.matches("赵六", fields));
    }
}
