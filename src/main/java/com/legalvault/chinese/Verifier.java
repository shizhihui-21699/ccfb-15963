package com.legalvault.chinese;

import java.util.List;

/**
 * 客户端精确校验：索引只保证"高召回"，最终是否命中由客户端在解密后的明文上判定。
 * <p>这既能压制二元组召回带来的误报，又不需要云端参与任何明文判断。
 * <p>同音判定：把查询词与文本中同长度窗口分别转成无声调拼音后比较。
 */
public final class Verifier {
    private Verifier() {}

    /**
     * @param term       已规范化的查询词
     * @param fieldTexts 已规范化的候选字段（标题/案号/当事人/案由等）
     */
    public static boolean matches(String term, List<String> fieldTexts) {
        if (term == null || term.isEmpty()) return true;
        for (String f : fieldTexts) {
            if (f == null || f.isEmpty()) continue;
            if (f.contains(term)) return true;
            if (homophoneIn(term, f)) return true;
        }
        return false;
    }

    /** term 的拼音是否等于 f 中某个同长度窗口的拼音。 */
    private static boolean homophoneIn(String term, String field) {
        if (!Pinyin.isAllHan(term) || term.length() < 2 || term.length() > 4) return false;
        String tp = Pinyin.of(term);
        if (tp.isEmpty()) return false;
        List<String> chars = Tokenizer.chars(field);
        int n = Tokenizer.chars(term).size();
        if (chars.size() < n) return false;
        for (int i = 0; i + n <= chars.size(); i++) {
            StringBuilder sb = new StringBuilder();
            for (int j = 0; j < n; j++) sb.append(chars.get(i + j));
            String window = sb.toString();
            if (!Pinyin.isAllHan(window)) continue;
            if (Pinyin.of(window).equals(tp)) return true;
        }
        return false;
    }
}
