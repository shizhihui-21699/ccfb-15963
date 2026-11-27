package org.lawfirm.dsse.zh;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Toneless pinyin of Han characters, used to make search tolerant of homophones (同音字).
 *
 * <p>Each character uses its primary (first-listed) reading so that documents and queries derive
 * exactly the same phonetic token without any ambiguity. A small surname table overrides the
 * primary reading when a surname character starts a token, which covers the common polyphonic
 * surnames (单 shàn, 曾 zēng, 解 xiè, 仇 qiú, 区 ōu, ...).
 */
public final class PinyinTable {

    private final Map<Character, String> primary = new HashMap<>();
    private final Map<Character, String> surname = new HashMap<>();

    public PinyinTable() {
        try (BufferedReader r = Resources.openGz("/zh/zh-pinyin.tsv.gz")) {
            String line;
            while ((line = r.readLine()) != null) {
                int tab = line.indexOf('\t');
                if (tab != 1) {
                    continue;
                }
                char ch = line.charAt(0);
                String readings = line.substring(tab + 1).trim();
                if (readings.isEmpty()) {
                    continue;
                }
                int sp = readings.indexOf(' ');
                primary.put(ch, sp < 0 ? readings : readings.substring(0, sp));
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        // Toneless surname readings that differ from the primary reading.
        String[][] s = {
                {"单", "shan"}, {"曾", "zeng"}, {"解", "xie"}, {"仇", "qiu"}, {"朴", "piao"},
                {"区", "ou"}, {"查", "zha"}, {"盖", "ge"}, {"乐", "yue"}, {"覃", "qin"},
                {"缪", "miao"}, {"翟", "zhai"}, {"尉", "yu"}, {"种", "chong"}, {"繁", "po"},
                {"员", "yun"}, {"折", "she"}, {"黑", "he"}, {"秘", "bi"}, {"冼", "xian"},
                {"郇", "huan"}, {"召", "shao"}, {"句", "gou"}, {"过", "guo"}, {"燕", "yan"},
                {"纪", "ji"}, {"眭", "sui"}, {"阚", "kan"}, {"都", "du"}, {"曲", "qu"},
        };
        for (String[] e : s) {
            surname.put(e[0].charAt(0), e[1]);
        }
    }

    /** Primary toneless reading, or {@code null} if the character has none. */
    public String of(char ch) {
        return primary.get(ch);
    }

    /** Primary reading unless the character is a polyphonic surname, then the surname reading. */
    public String ofSurname(char ch) {
        return surname.getOrDefault(ch, primary.get(ch));
    }

    /**
     * Phonetic token for a two-character sequence: {@code py1|py2}, applying the surname rule to
     * the first character. Returns {@code null} when either character lacks a reading.
     */
    public String bigram(char a, char b) {
        String pa = ofSurname(a);
        String pb = of(b);
        if (pa == null || pb == null) {
            return null;
        }
        return pa + "|" + pb;
    }

    /** Phonetic token for a word: syllables joined with {@code |}. */
    public String word(String w) {
        StringBuilder sb = new StringBuilder(w.length() * 5);
        for (int i = 0; i < w.length(); i++) {
            char c = w.charAt(i);
            String p = i == 0 ? ofSurname(c) : of(c);
            if (p == null) {
                return null;
            }
            if (i > 0) {
                sb.append('|');
            }
            sb.append(p);
        }
        return sb.toString();
    }

    /** Fallback phonetic token for a character with no table entry, stable across both sides. */
    public static String fallback(char ch) {
        return "u" + Integer.toHexString(ch).toLowerCase(Locale.ROOT);
    }
}
