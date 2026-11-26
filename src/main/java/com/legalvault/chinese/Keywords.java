package com.legalvault.chinese;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 检索键（变体）生成。索引端与查询端共用同一套规则，保证键空间严格对齐。
 *
 * <p>变体格式（前缀区分类型）：
 * <ul>
 *   <li>{@code b|二字}：相邻汉字二元组。<b>这是主索引</b>——它保证任意 ≥2 字子串都可召回，
 *       且数量远小于"每个整词再存一份"。</li>
 *   <li>{@code p|pinyin}：姓名类词的无声调拼音，用于同音检索（张三/章叁）。</li>
 *   <li>{@code w|串}：字母数字串（案号、英文缩写）；汉字整词不再单独建键（二元组已覆盖）。</li>
 *   <li>{@code c|案号}：案号压缩形式。</li>
 * </ul>
 *
 * <p>二元组只在本字段<b>内部</b>生成、不跨字段拼接，避免"…书（2023"这类无意义噪声键。
 */
public final class Keywords {
    public static final String BIGRAM = "b|";
    public static final String PINYIN = "p|";
    public static final String WORD = "w|";
    public static final String CASE = "c|";

    /** 单字段允许生成的最大变体数，防止异常长文本撑爆索引。 */
    public static final int MAX_VARIANTS = 30_000;

    private final boolean indexPinyinForShortWords;

    /** 默认只为"像姓名"的词建拼音键（同音检索的诉求正来自姓名）。 */
    public Keywords() {
        this(false);
    }

    public Keywords(boolean indexPinyinForShortWords) {
        this.indexPinyinForShortWords = indexPinyinForShortWords;
    }

    /**
     * 文本 → 变体。文档与查询共用。
     * @param text 已规范化的文本
     */
    public Set<String> variants(String text) {
        Set<String> out = new LinkedHashSet<>();
        if (text == null || text.isEmpty()) return out;

        List<String> chars = Tokenizer.chars(text);
        for (int i = 0; i + 1 < chars.size(); i++) {
            String a = chars.get(i);
            String b = chars.get(i + 1);
            if (Pinyin.isAllHan(a) && Pinyin.isAllHan(b)) {
                out.add(BIGRAM + a + b);
                if (out.size() >= MAX_VARIANTS) return out;
            }
        }

        for (Tokenizer.Word w : Tokenizer.segment(text)) {
            String t = w.text();
            if (t.length() < 2) continue;
            if (Pinyin.isAllHan(t)) {
                maybePinyin(out, t);
            } else if (isAlnumWord(t)) {
                out.add(WORD + t.toLowerCase(Locale.ROOT));
            }
            if (out.size() >= MAX_VARIANTS) break;
        }

        for (String caseNo : CaseNumbers.extract(text)) out.add(CASE + caseNo);
        return out;
    }

    /**
     * 查询词拆成"必备二元组"与"可替代键"。
     * <ul>
     *   <li>汉字词：必备 = 其全部二元组（≥3 字时要求全部命中，把误召回拦截在服务端）；</li>
     *   <li>可替代 = 姓名的拼音键（同音文档不会有相同汉字，只能靠拼音召回）。</li>
     *   <li>字母数字：必备为空，可替代 = 整串键与案号键。</li>
     * </ul>
     */
    public Clause clause(String rawTerm) {
        String norm = normalizeTerm(rawTerm);
        List<String> required = new ArrayList<>();
        List<String> alternative = new ArrayList<>();
        if (norm.isEmpty()) return new Clause(rawTerm, norm, required, alternative);

        if (Pinyin.isAllHan(norm)) {
            List<String> chars = Tokenizer.chars(norm);
            for (int i = 0; i + 1 < chars.size(); i++) {
                required.add(BIGRAM + chars.get(i) + chars.get(i + 1));
            }
            if (Surnames.isNameLike(norm) || (indexPinyinForShortWords && norm.length() <= 4)) {
                String py = Pinyin.of(norm);
                if (!py.isEmpty()) alternative.add(PINYIN + py);
            }
        } else {
            String alnum = norm.replaceAll("[^0-9a-z]", "");
            if (alnum.length() >= 2) alternative.add(WORD + alnum);
            for (String caseNo : CaseNumbers.extract(norm)) alternative.add(CASE + caseNo);
        }
        return new Clause(rawTerm, norm, required, alternative);
    }

    /** 一个检索子句：{@code required} 必须全部命中，或任一 {@code alternative} 命中。 */
    public record Clause(String raw, String normalized, List<String> required, List<String> alternative) {
        public boolean isEmpty() {
            return required.isEmpty() && alternative.isEmpty();
        }

        public List<String> allVariants() {
            List<String> out = new ArrayList<>(required.size() + alternative.size());
            out.addAll(required);
            out.addAll(alternative);
            return out;
        }
    }

    /** 查询词的正规化：规范化 + 去掉首尾标点。 */
    public static String normalizeTerm(String raw) {
        String s = TextNormalizer.normalize(raw);
        return s.replaceAll("^[\\p{Punct}\\s、，。；：！？（）【】《》]+", "")
                .replaceAll("[\\p{Punct}\\s、，。；：！？（）【】《》]+$", "");
    }

    public Set<String> forTerm(String rawTerm) {
        Clause c = clause(rawTerm);
        return new LinkedHashSet<>(c.allVariants());
    }

    private void maybePinyin(Set<String> out, String word) {
        if (!Pinyin.isAllHan(word)) return;
        if (word.length() < 2 || word.length() > 4) return;
        if (!Surnames.isNameLike(word) && !indexPinyinForShortWords) return;
        String py = Pinyin.of(word);
        if (!py.isEmpty()) out.add(PINYIN + py);
    }

    private static boolean isAlnumWord(String t) {
        boolean any = false;
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '-' || c == '_')) return false;
            if (Character.isLetterOrDigit(c)) any = true;
        }
        return any;
    }
}
