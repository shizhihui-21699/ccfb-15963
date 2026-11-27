package org.lawfirm.dsse.zh;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Folds Chinese text into the canonical form used for both indexing and querying.
 *
 * <ol>
 *   <li>Unicode NFKC (full-width to half-width, compatibility ideographs).</li>
 *   <li>Traditional to Simplified, phrase dictionary first (longest match) then character table.</li>
 *   <li>ASCII letters lower-cased; everything that is not a Han character or alphanumeric becomes
 *       a single space.</li>
 * </ol>
 *
 * <p>The same function is applied to documents and to queries, so a traditional-character query
 * and a simplified document meet in the middle. Variant characters handled only by the phrase
 * table (e.g. {@code 一坏 -> 一坯}) are converted in context.
 */
public final class ChineseNormalizer {

    private final Map<Character, List<Map.Entry<String, String>>> phrasesByFirst;
    private final Map<Character, String> charMap;
    private final int maxPhraseLen;

    public ChineseNormalizer() {
        Map<Character, List<Map.Entry<String, String>>> phrases = new HashMap<>();
        int[] maxLen = {0};
        forEachDataLine("/zh/zh-t2s-phrases.tsv.gz", (k, v) -> {
            if (k.length() < 1) {
                return;
            }
            phrases.computeIfAbsent(k.charAt(0), x -> new ArrayList<>()).add(Map.entry(k, v));
            maxLen[0] = Math.max(maxLen[0], k.length());
        });
        phrases.values().forEach(l -> l.sort((a, b) -> Integer.compare(b.getKey().length(), a.getKey().length())));

        Map<Character, String> chars = new HashMap<>();
        forEachDataLine("/zh/zh-t2s-chars.tsv.gz", (k, v) -> {
            if (k.length() == 1 && v.length() == 1) {
                chars.put(k.charAt(0), v);
            }
        });
        this.phrasesByFirst = phrases;
        this.charMap = chars;
        this.maxPhraseLen = maxLen[0];
    }

    private interface LineConsumer {
        void accept(String key, String value);
    }

    private static void forEachDataLine(String resource, LineConsumer consumer) {
        try (BufferedReader r = Resources.openGz(resource)) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.isEmpty() || line.charAt(0) == '#') {
                    continue;
                }
                int tab = line.indexOf('\t');
                if (tab <= 0) {
                    continue;
                }
                consumer.accept(line.substring(0, tab), line.substring(tab + 1));
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Traditional -> simplified for a whole string (no folding of punctuation). */
    public String toSimplified(String input) {
        String s = Normalizer.normalize(input, Normalizer.Form.NFKC);
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            List<Map.Entry<String, String>> cands = phrasesByFirst.get(c);
            boolean matched = false;
            if (cands != null) {
                for (Map.Entry<String, String> e : cands) {
                    String k = e.getKey();
                    if (i + k.length() <= s.length() && s.startsWith(k, i)) {
                        out.append(e.getValue());
                        i += k.length();
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) {
                out.append(charMap.getOrDefault(c, String.valueOf(c)));
                i++;
            }
        }
        return out.toString();
    }

    /**
     * Canonical folded form: simplified Han + lower-case ASCII alphanumerics, separators as single
     * spaces, trimmed.
     */
    public String normalize(String input) {
        String simplified = toSimplified(input);
        StringBuilder out = new StringBuilder(simplified.length());
        boolean pendingSpace = false;
        for (int i = 0; i < simplified.length(); ) {
            int cp = simplified.codePointAt(i);
            i += Character.charCount(cp);
            if (isHan(cp) || Character.isLetterOrDigit(cp)) {
                if (pendingSpace && out.length() > 0) {
                    out.append(' ');
                }
                pendingSpace = false;
                out.appendCodePoint(Character.isLetter(cp) ? Character.toLowerCase(cp) : cp);
            } else {
                pendingSpace = true;
            }
        }
        return out.toString().toLowerCase(Locale.ROOT);
    }

    public static boolean isHan(int cp) {
        Character.UnicodeScript script = Character.UnicodeScript.of(cp);
        return script == Character.UnicodeScript.HAN;
    }

    public static boolean isHan(char c) {
        return isHan((int) c);
    }

    public int maxPhraseLength() {
        return maxPhraseLen;
    }
}
