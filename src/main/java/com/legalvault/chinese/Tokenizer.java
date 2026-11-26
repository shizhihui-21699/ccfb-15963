package com.legalvault.chinese;

import com.huaban.analysis.jieba.JiebaSegmenter;
import com.huaban.analysis.jieba.SegToken;
import com.huaban.analysis.jieba.WordDictionary;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/** jieba 分词封装：加载法律术语用户词典，提供带偏移的分词结果。 */
public final class Tokenizer {
    public record Word(String text, int start, int end) {}

    private static final AtomicBoolean DICT_LOADED = new AtomicBoolean(false);
    private static final AtomicReference<JiebaSegmenter> SEG = new AtomicReference<>();
    private static final Object LOCK = new Object();

    private Tokenizer() {}

    public static JiebaSegmenter segmenter() {
        JiebaSegmenter s = SEG.get();
        if (s != null) return s;
        synchronized (LOCK) {
            s = SEG.get();
            if (s != null) return s;
            // jieba 会向 System.out 打印"词典加载完成"等日志；临时静默，避免污染 CLI 的 JSON 输出。
            PrintStream realOut = System.out;
            try {
                System.setOut(QUIET);
                if (DICT_LOADED.compareAndSet(false, true)) {
                    loadUserDict();
                }
                s = new JiebaSegmenter();
            } finally {
                System.setOut(realOut);
            }
            SEG.set(s);
            return s;
        }
    }

    private static final PrintStream QUIET = new PrintStream(OutputStream.nullOutputStream());

    private static void loadUserDict() {
        // jieba 的 WordDictionary 是全局单例，用户词典只能在构造 JiebaSegmenter 前加载一次。
        try (InputStream in = Tokenizer.class.getResourceAsStream("/legal-dict.txt")) {
            if (in == null) return;
            StringBuilder sb = new StringBuilder();
            for (String line : new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\\R")) {
                String t = line.strip();
                if (t.isEmpty() || t.startsWith("#")) continue; // jieba 不支持注释行
                sb.append(t).append('\n');
            }
            Path tmp = Files.createTempFile("legalvault-dict-", ".txt");
            tmp.toFile().deleteOnExit();
            Files.writeString(tmp, sb.toString(), StandardCharsets.UTF_8);
            WordDictionary.getInstance().loadUserDict(tmp);
        } catch (IOException | RuntimeException ignored) {
            // 词典不可用时退化为内置词典，不影响正确性，只影响分词粒度。
        }
    }

    /** SEARCH 模式：输出可重叠词，适合建索引（召回高）。 */
    public static List<Word> segment(String normalizedText) {
        List<SegToken> tokens = segmenter().process(normalizedText, JiebaSegmenter.SegMode.SEARCH);
        List<Word> out = new ArrayList<>(tokens.size());
        for (SegToken t : tokens) {
            String w = t.word.strip();
            if (!w.isEmpty()) out.add(new Word(w, t.startOffset, t.endOffset));
        }
        return out;
    }

    /** 把整段文本切成字符列表（按码点），用于 bigram。 */
    public static List<String> chars(String s) {
        List<String> out = new ArrayList<>(s.length());
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            int n = Character.charCount(cp);
            out.add(s.substring(i, i + n));
            i += n;
        }
        return out;
    }

    public static String resourceUtf8(String name) {
        try (InputStream in = Tokenizer.class.getResourceAsStream(name)) {
            if (in == null) return "";
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "";
        }
    }
}
