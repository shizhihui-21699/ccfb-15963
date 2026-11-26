package com.legalvault.engine;

import com.legalvault.chinese.Keywords;
import com.legalvault.chinese.TextNormalizer;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** 查询规划：把用户输入拆成若干检索子句。 */
public final class QueryPlan {
    private QueryPlan() {}

    /** 把查询串拆成若干子句；子句之间是"与"。 */
    public static List<Keywords.Clause> parse(String query, Keywords kw) {
        List<Keywords.Clause> out = new ArrayList<>();
        for (String raw : split(query)) {
            Keywords.Clause c = kw.clause(raw);
            if (!c.isEmpty()) out.add(c);
        }
        return out;
    }

    /** 按空白与标点切词；连续字母数字视为一个词。 */
    public static List<String> split(String query) {
        List<String> out = new ArrayList<>();
        if (query == null) return out;
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i < query.length(); ) {
            int cp = query.codePointAt(i);
            if (Character.isWhitespace(cp) || isSeparator(cp)) {
                if (cur.length() > 0) { out.add(cur.toString()); cur.setLength(0); }
            } else {
                cur.appendCodePoint(cp);
            }
            i += Character.charCount(cp);
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out;
    }

    private static boolean isSeparator(int cp) {
        return switch (Character.getType(cp)) {
            case Character.CONNECTOR_PUNCTUATION, Character.DASH_PUNCTUATION, Character.START_PUNCTUATION,
                 Character.END_PUNCTUATION, Character.INITIAL_QUOTE_PUNCTUATION, Character.FINAL_QUOTE_PUNCTUATION,
                 Character.OTHER_PUNCTUATION, Character.MATH_SYMBOL, Character.CURRENCY_SYMBOL,
                 Character.MODIFIER_SYMBOL, Character.OTHER_SYMBOL, Character.CONTROL -> true;
            default -> false;
        };
    }

    /**
     * 索引端：对文档的可检索字段分别生成变体。
     * <p>各字段独立生成二元组，避免跨字段拼接产生噪声键。
     */
    public static Set<String> documentVariants(String title, String caseNo, List<String> parties,
                                               String cause, String body, boolean indexBody, Keywords kw) {
        Set<String> out = new LinkedHashSet<>();
        addField(out, title, kw);
        addField(out, caseNo, kw);
        addField(out, cause, kw);
        for (String p : parties) addField(out, p, kw);
        if (indexBody) addField(out, body, kw);
        return out;
    }

    private static void addField(Set<String> out, String field, Keywords kw) {
        if (field == null || field.isBlank()) return;
        out.addAll(kw.variants(TextNormalizer.normalize(field)));
    }

    /** 客户端精确校验用的明文片段（已规范化）。 */
    public static List<String> verifyFields(String title, String caseNo, List<String> parties,
                                            String cause, String body, boolean indexBody) {
        List<String> f = new ArrayList<>();
        addVerify(f, title);
        addVerify(f, caseNo);
        addVerify(f, cause);
        for (String p : parties) addVerify(f, p);
        if (indexBody) addVerify(f, body);
        return f;
    }

    private static void addVerify(List<String> f, String s) {
        if (s != null && !s.isBlank()) f.add(TextNormalizer.normalize(s));
    }
}
