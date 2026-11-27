package org.lawfirm.dsse.zh;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Turns raw Chinese text into the index terms a document contributes, and expands a query into
 * interchangeable term groups.
 *
 * <h2>Document terms</h2>
 * For every Han word {@code w} from the segmenter it emits {@code w:zw:w} (the word) and
 * {@code w:py:...} (its toneless pinyin). For every pair of adjacent Han characters anywhere in the
 * text it additionally emits {@code g:zw:ab} and {@code g:py:...}. The bigrams are what let a name
 * such as {@code 张某某} be found even when the segmenter chops it differently in the document than
 * in the query; the pinyin forms are what make same-sounding spellings meet.
 *
 * <h2>Query terms</h2>
 * A query is split into words, and each word becomes one group of interchangeable terms: the word,
 * its pinyin, and its internal character bigrams (with pinyin). A document matches a query word if
 * it contains any term in the group; it matches the query if it matches every word. So
 * {@code 张伟 借款} behaves as AND of the two words, each of which may match through a variant
 * spelling.
 */
public final class TermExtractor {

    private final ChineseNormalizer normalizer;
    private final Segmenter segmenter;
    private final PinyinTable pinyin;

    public TermExtractor(ChineseNormalizer normalizer, Segmenter segmenter, PinyinTable pinyin) {
        this.normalizer = normalizer;
        this.segmenter = segmenter;
        this.pinyin = pinyin;
    }

    public static TermExtractor createDefault() {
        return new TermExtractor(new ChineseNormalizer(), new Segmenter(new Lexicon()), new PinyinTable());
    }

    /** Index terms contributed by a document's text. */
    public Set<String> documentTerms(String text) {
        String canonical = normalizer.normalize(text);
        Set<String> out = new LinkedHashSet<>();
        for (String w : segmenter.segment(canonical)) {
            if (w.isEmpty()) {
                continue;
            }
            if (isAllHan(w)) {
                out.add("w:zw:" + w);
                String py = pinyin.word(w);
                if (py != null) {
                    out.add("w:py:" + py);
                }
            } else {
                out.add("a:" + w);
            }
        }
        StringBuilder run = new StringBuilder();
        for (int i = 0; i <= canonical.length(); i++) {
            boolean han = i < canonical.length() && ChineseNormalizer.isHan(canonical.charAt(i));
            if (han) {
                run.append(canonical.charAt(i));
            } else {
                addBigramTerms(run.toString(), out);
                run.setLength(0);
            }
        }
        return out;
    }

    /**
     * Query expansion: one group of interchangeable terms per query word. Matching every group
     * (AND) over the groups is the intended query semantics.
     */
    public List<Set<String>> queryGroups(String text) {
        String canonical = normalizer.normalize(text);
        List<Set<String>> groups = new ArrayList<>();
        for (String w : segmenter.segment(canonical)) {
            if (w.isEmpty()) {
                continue;
            }
            Set<String> g = new LinkedHashSet<>();
            if (isAllHan(w)) {
                g.add("w:zw:" + w);
                String py = pinyin.word(w);
                if (py != null) {
                    g.add("w:py:" + py);
                }
                addBigramTerms(w, g);
            } else {
                g.add("a:" + w);
            }
            groups.add(g);
        }
        return groups;
    }

    /** Terms for text that has already been passed through {@link ChineseNormalizer#normalize}. */
    public Set<String> documentTermsCanonical(String canonical) {
        Set<String> out = new LinkedHashSet<>();
        for (String w : segmenter.segment(segmenterSafe(canonical))) {
            if (w.isEmpty()) {
                continue;
            }
            if (isAllHan(w)) {
                out.add("w:zw:" + w);
                String py = pinyin.word(w);
                if (py != null) {
                    out.add("w:py:" + py);
                }
            } else {
                out.add("a:" + w);
            }
        }
        addBigramTerms(canonical, out);
        return out;
    }

    private static String segmenterSafe(String canonical) {
        return canonical;
    }

    private void addBigramTerms(String hanRun, Set<String> out) {
        // Caller may pass a mixed string; only contiguous Han pairs count.
        char prev = 0;
        boolean havePrev = false;
        for (int i = 0; i < hanRun.length(); i++) {
            char c = hanRun.charAt(i);
            if (!ChineseNormalizer.isHan(c)) {
                havePrev = false;
                continue;
            }
            if (havePrev) {
                out.add("g:zw:" + prev + c);
                String py = pinyin.bigram(prev, c);
                if (py != null) {
                    out.add("g:py:" + py);
                }
            }
            prev = c;
            havePrev = true;
        }
    }

    private static boolean isAllHan(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (!ChineseNormalizer.isHan(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }
}
