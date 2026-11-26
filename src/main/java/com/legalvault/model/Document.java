package com.legalvault.model;

import java.util.List;
import java.util.Map;

/**
 * 一份待入档的案卷。只有"元数据可见字段"默认进入索引；
 * 正文 {@code body} 默认仅加密存储、不建索引（可开启全文索引）。
 */
public record Document(
        String title,
        String caseNo,
        List<String> parties,
        String cause,
        String body,
        Map<String, String> extra) {

    public Document {
        title = title == null ? "" : title;
        caseNo = caseNo == null ? "" : caseNo;
        parties = parties == null ? List.of() : List.copyOf(parties);
        cause = cause == null ? "" : cause;
        body = body == null ? "" : body;
        extra = extra == null ? Map.of() : Map.copyOf(extra);
    }

    public static Document of(String title, String caseNo, List<String> parties, String cause) {
        return new Document(title, caseNo, parties, cause, "", Map.of());
    }

    public static Document of(String title, String caseNo, List<String> parties, String cause, String body) {
        return new Document(title, caseNo, parties, cause, body, Map.of());
    }
}
