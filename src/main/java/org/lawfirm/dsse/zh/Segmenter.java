package org.lawfirm.dsse.zh;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Dictionary + HMM word segmentation, in the spirit of jieba's finalseg.
 *
 * <p>The dictionary pass is a dynamic program maximising the sum of log word frequencies; a Han
 * character not covered by any dictionary word falls back to a low-probability single-character
 * segment. Runs of such unknown characters are then re-segmented with a 4-state (B/M/E/S) hidden
 * Markov model whose emission and transition tables are the jieba ones. The second pass is what
 * turns an out-of-vocabulary party name such as {@code 张三} into one token rather than two.
 */
public final class Segmenter {

    private static final double UNKNOWN_CHAR_LOG_PROB = -12.0;
    private static final double NEG_INF = -1e300;
    private static final double MIN_EMIT = -99.0;

    private static final char[] STATES = {'B', 'M', 'E', 'S'};
    private static final Map<Character, Integer> STATE_INDEX = Map.of('B', 0, 'M', 1, 'E', 2, 'S', 3);

    private final Lexicon lexicon;
    private final double logTotal;
    private final double[] start = new double[4];
    private final double[][] trans = new double[4][4];
    private final Map<Character, double[]> emit = new HashMap<>();

    public Segmenter(Lexicon lexicon) {
        this.lexicon = lexicon;
        this.logTotal = Math.log(lexicon.totalFrequency());
        for (int i = 0; i < 4; i++) {
            start[i] = NEG_INF;
            for (int j = 0; j < 4; j++) {
                trans[i][j] = NEG_INF;
            }
        }
        try (BufferedReader r = Resources.open("/zh/zh-hmm-params.tsv")) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.isEmpty() || line.charAt(0) == '#') {
                    continue;
                }
                String[] p = line.split("\t");
                if (p[0].equals("S") && p.length >= 3) {
                    start[STATE_INDEX.get(p[1].charAt(0))] = Double.parseDouble(p[2]);
                } else if (p[0].equals("T") && p.length >= 4) {
                    trans[STATE_INDEX.get(p[1].charAt(0))][STATE_INDEX.get(p[2].charAt(0))] =
                            Double.parseDouble(p[3]);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        try (BufferedReader r = Resources.openGz("/zh/zh-hmm-emit.tsv.gz")) {
            String line;
            while ((line = r.readLine()) != null) {
                String[] p = line.split("\t");
                if (p.length < 5) {
                    continue;
                }
                double[] v = new double[4];
                for (int i = 0; i < 4; i++) {
                    v[i] = Double.parseDouble(p[i + 1]);
                }
                emit.put(p[0].charAt(0), v);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Splits a canonical (space-separated) normalized string and segments each Han run. */
    public List<String> segment(String normalized) {
        List<String> out = new ArrayList<>();
        for (String chunk : normalized.split(" ")) {
            if (chunk.isEmpty()) {
                continue;
            }
            int i = 0;
            while (i < chunk.length()) {
                boolean han = ChineseNormalizer.isHan(chunk.charAt(i));
                int j = i;
                while (j < chunk.length() && ChineseNormalizer.isHan(chunk.charAt(j)) == han) {
                    j++;
                }
                String part = chunk.substring(i, j);
                if (han) {
                    out.addAll(segmentHan(part));
                } else {
                    out.add(part);
                }
                i = j;
            }
        }
        return out;
    }

    /** Segments one Han run. */
    public List<String> segmentHan(String run) {
        int n = run.length();
        if (n == 0) {
            return List.of();
        }
        double[] best = new double[n + 1];
        int[] back = new int[n + 1];
        best[0] = 0.0;
        for (int i = 1; i <= n; i++) {
            best[i] = NEG_INF;
        }
        for (int i = 0; i < n; i++) {
            if (best[i] == NEG_INF) {
                continue;
            }
            int maxLen = Math.min(lexicon.maxLength(), n - i);
            for (int len = 1; len <= maxLen; len++) {
                String w = run.substring(i, i + len);
                int f = lexicon.frequency(w);
                double score;
                if (f > 0) {
                    // log p(w): subtract log(total) per emitted word so that a route of many
                    // short words is penalised relative to one longer word (the jieba DP).
                    score = best[i] + Math.log(f) - logTotal;
                } else if (len == 1) {
                    score = best[i] + Math.log(1.0) - logTotal;
                } else {
                    continue;
                }
                if (score > best[i + len]) {
                    best[i + len] = score;
                    back[i + len] = len;
                }
            }
        }
        List<String> parts = new ArrayList<>();
        int i = n;
        while (i > 0) {
            int len = Math.max(1, back[i]);
            parts.add(0, run.substring(i - len, i));
            i -= len;
        }
        return resolveUnknown(parts);
    }

    /**
     * Re-segments maximal runs of single-character pieces with the HMM, following jieba: any run
     * of consecutive one-character words is a candidate for an out-of-vocabulary word, even when
     * each character is itself a dictionary word.
     */
    private List<String> resolveUnknown(List<String> parts) {
        List<String> out = new ArrayList<>();
        StringBuilder run = new StringBuilder();
        for (String p : parts) {
            boolean single = p.length() == 1 && ChineseNormalizer.isHan(p.charAt(0));
            if (single) {
                run.append(p);
            } else {
                flushRun(run, out);
                out.add(p);
            }
        }
        flushRun(run, out);
        return out;
    }

    private void flushRun(StringBuilder run, List<String> out) {
        if (run.length() == 0) {
            return;
        }
        out.addAll(hmm(run.toString()));
        run.setLength(0);
    }

    private List<String> hmm(String s) {
        int n = s.length();
        if (n == 0) {
            return List.of();
        }
        double[][] v = new double[n][4];
        int[][] bp = new int[n][4];
        for (int st = 0; st < 4; st++) {
            v[0][st] = start[st] + emission(s.charAt(0), st);
            bp[0][st] = -1;
        }
        for (int t = 1; t < n; t++) {
            for (int cur = 0; cur < 4; cur++) {
                double best = NEG_INF;
                int arg = 0;
                for (int prev = 0; prev < 4; prev++) {
                    if (!allowed(prev, cur)) {
                        continue;
                    }
                    double cand = v[t - 1][prev] + trans[prev][cur];
                    if (cand > best) {
                        best = cand;
                        arg = prev;
                    }
                }
                v[t][cur] = best + emission(s.charAt(t), cur);
                bp[t][cur] = arg;
            }
        }
        int last = (v[n - 1][2] >= v[n - 1][3]) ? 2 : 3; // prefer E over S on ties
        int[] path = new int[n];
        path[n - 1] = last;
        for (int t = n - 1; t > 0; t--) {
            path[t - 1] = Math.max(0, bp[t][path[t]]);
        }
        List<String> words = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        for (int t = 0; t < n; t++) {
            cur.append(s.charAt(t));
            char st = STATES[path[t]];
            if (st == 'E' || st == 'S') {
                words.add(cur.toString());
                cur.setLength(0);
            }
        }
        if (cur.length() > 0) {
            words.add(cur.toString());
        }
        return words;
    }

    private double emission(char c, int state) {
        double[] row = emit.get(c);
        return row == null ? MIN_EMIT : Math.max(MIN_EMIT, row[state]);
    }

    private static boolean allowed(int prev, int cur) {
        return switch (STATES[cur]) {
            case 'B' -> STATES[prev] == 'E' || STATES[prev] == 'S';
            case 'M' -> STATES[prev] == 'M' || STATES[prev] == 'B';
            case 'E' -> STATES[prev] == 'B' || STATES[prev] == 'M';
            default -> STATES[prev] == 'S' || STATES[prev] == 'E';
        };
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
