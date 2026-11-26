package com.legalvault.chinese;

import com.ibm.icu.text.Normalizer2;
import com.ibm.icu.text.Transliterator;

import java.util.Locale;

/**
 * 文本规范化：NFKC 全半角统一 → 小写 → 繁体转简体 → 异体字归一。
 * <p>目标是让"臺灣/台湾""裏/裡/里""峯/峰"等写法落进同一个检索键。
 * <p>ICU 的 Transliterator 不是线程安全的，这里用 ThreadLocal 各持一份。
 */
public final class TextNormalizer {
    private static final Normalizer2 NFKC = Normalizer2.getNFKCInstance();

    private static final ThreadLocal<Transliterator> T2S = ThreadLocal.withInitial(
            () -> Transliterator.getInstance("Traditional-Simplified"));

    /** 简繁转换覆盖不到的常见异体字/旧字形补丁。 */
    private static final String[][] VARIANTS = {
            // 地名/人名常见异体
            {"峯", "峰"}, {"堃", "坤"}, {"淼", "渺"}, {"喆", "哲"}, {"昇", "升"},
            {"麪", "面"}, {"麵", "面"}, {"祇", "只"}, {"衹", "只"}, {"牠", "它"},
            {"妳", "你"}, {"傑", "杰"}, {"槓", "杠"}, {"粧", "妆"}, {"儘", "尽"},
            {"嚐", "尝"}, {"週", "周"}, {"遊", "游"}, {"鍊", "炼"}, {"鍾", "钟"},
            {"鐘", "钟"}, {"鬍", "胡"}, {"鬚", "须"}, {"囪", "囱"}, {"冑", "胄"},
    };

    private TextNormalizer() {}

    /** 完整规范化：用于生成检索键。保留标点（分词需要），只做字形层面的统一。 */
    public static String normalize(String text) {
        if (text == null) return "";
        String s = NFKC.normalize(text);
        s = s.toLowerCase(Locale.ROOT);
        s = T2S.get().transliterate(s);
        s = foldVariants(s);
        return s;
    }

    /** 更激进的规范化：去掉所有非文字/非数字字符，用于案号等精确匹配。 */
    public static String compact(String text) {
        StringBuilder sb = new StringBuilder();
        String s = normalize(text);
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (Character.isLetterOrDigit(cp)) sb.appendCodePoint(cp);
            i += Character.charCount(cp);
        }
        return sb.toString();
    }

    private static String foldVariants(String s) {
        StringBuilder sb = null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            String rep = null;
            for (String[] v : VARIANTS) {
                if (v[0].charAt(0) == c) { rep = v[1]; break; }
            }
            if (rep != null) {
                if (sb == null) sb = new StringBuilder(s.length() + 8).append(s, 0, i);
                sb.append(rep);
            } else if (sb != null) {
                sb.append(c);
            }
        }
        return sb == null ? s : sb.toString();
    }
}
