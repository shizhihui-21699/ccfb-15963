package com.legalvault.chinese;

import com.ibm.icu.text.Transliterator;

import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 汉字转拼音（无声调、去空格），用于同音检索。
 * <p>使用 ICU 的 Han-Latin/Names 转换器：它内置姓氏读音表，能把"单/曾/解/查/区/仇/朴/乐/尉迟"
 * 等多音姓氏读对（例如 单 → shan、曾 → zeng、解 → xie），显著优于逐字默认读音。
 * <p>ü 会被 Latin-ASCII 归一为 u（吕/鲁 同键），这正是同音检索希望的效果。
 */
public final class Pinyin {
    private static final ThreadLocal<Transliterator> HAN_LATIN = ThreadLocal.withInitial(
            () -> Transliterator.getInstance("Han-Latin/Names; Latin-ASCII"));
    /** 词级缓存：语料中姓名高度重复，缓存命中率很高，避免逐篇调用 ICU。 */
    private static final Map<String, String> CACHE = new ConcurrentHashMap<>();
    private static final int CACHE_LIMIT = 200_000;

    private Pinyin() {}

    /** 返回小写、仅含 a-z0-9 的拼音串；若输入不含汉字则返回空串。 */
    public static String of(String cjk) {
        if (cjk == null || cjk.isEmpty() || !containsHan(cjk)) return "";
        String cached = CACHE.get(cjk);
        if (cached != null) return cached;
        String raw = HAN_LATIN.get().transliterate(cjk);
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = Character.toLowerCase(raw.charAt(i));
            if (c >= 'a' && c <= 'z') sb.append(c);
            else if (c >= '0' && c <= '9') sb.append(c);
            else if (c == '\'' || c == ' ') continue;
        }
        String out = sb.toString();
        if (CACHE.size() < CACHE_LIMIT) CACHE.putIfAbsent(cjk.toLowerCase(Locale.ROOT), out);
        return out;
    }

    public static boolean containsHan(String s) {
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (Character.UnicodeScript.of(cp) == Character.UnicodeScript.HAN) return true;
            i += Character.charCount(cp);
        }
        return false;
    }

    public static boolean isAllHan(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (Character.UnicodeScript.of(cp) != Character.UnicodeScript.HAN) return false;
            i += Character.charCount(cp);
        }
        return true;
    }

    public static void clearCache() {
        CACHE.clear();
    }
}
