package com.legalvault.chinese;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** 案号抽取与压缩：把"（2023）京0101刑初123号"归一为"2023京0101刑初123号"。 */
public final class CaseNumbers {
    private static final Pattern CN_CASE = Pattern.compile(
            "[（(【\\[]?\\s*(\\d{4})\\s*[)）】\\]]?\\s*([\\u4e00-\\u9fa5]{1,6}\\d{0,8}[\\u4e00-\\u9fa5]{1,8}\\d{1,8})\\s*号");

    private CaseNumbers() {}

    public static List<String> extract(String normalizedText) {
        List<String> out = new ArrayList<>();
        if (normalizedText == null) return out;
        Matcher m = CN_CASE.matcher(normalizedText);
        while (m.find()) {
            String compact = (m.group(1) + m.group(2) + "号").replaceAll("[^0-9a-z\\u4e00-\\u9fa5]", "");
            if (compact.length() >= 6 && !out.contains(compact)) out.add(compact);
        }
        return out;
    }
}
