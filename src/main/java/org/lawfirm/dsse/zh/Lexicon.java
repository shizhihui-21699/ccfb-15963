package org.lawfirm.dsse.zh;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.HashMap;
import java.util.Map;

/** Word frequency lexicon compiled from the jieba dictionary (CJK words with frequency >= 20). */
public final class Lexicon {

    public static final int MAX_WORD_LEN = 8;

    private final Map<String, Integer> freq = new HashMap<>();
    private final long total;
    private final int maxLen;

    public Lexicon() {
        long[] sum = {0L};
        int[] max = {0};
        try (BufferedReader r = Resources.openGz("/zh/zh-lexicon.tsv.gz")) {
            String line;
            while ((line = r.readLine()) != null) {
                int tab = line.indexOf('\t');
                if (tab <= 0) {
                    continue;
                }
                String w = line.substring(0, tab);
                if (w.length() > MAX_WORD_LEN) {
                    continue;
                }
                int f;
                try {
                    f = Integer.parseInt(line.substring(tab + 1).trim());
                } catch (NumberFormatException e) {
                    continue;
                }
                freq.put(w, f);
                sum[0] += f;
                max[0] = Math.max(max[0], w.length());
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        this.total = Math.max(1, sum[0]);
        this.maxLen = Math.min(MAX_WORD_LEN, max[0]);
    }

    public boolean has(String word) {
        return freq.containsKey(word);
    }

    public int frequency(String word) {
        return freq.getOrDefault(word, 0);
    }

    public long totalFrequency() {
        return total;
    }

    public int maxLength() {
        return maxLen;
    }

    public int size() {
        return freq.size();
    }
}
