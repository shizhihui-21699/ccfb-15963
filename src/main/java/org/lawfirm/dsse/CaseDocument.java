package org.lawfirm.dsse;

import java.util.Set;

/**
 * A case document as the firm sees it.
 *
 * @param docId   stable identifier chosen by the firm (never sent to the server in clear)
 * @param title   human title, searched like the body
 * @param body    full text
 * @param parties names that should always be searchable (added to the indexed text)
 */
public record CaseDocument(String docId, String title, String body, Set<String> parties) {

    public CaseDocument {
        if (docId == null || docId.isBlank()) {
            throw new IllegalArgumentException("docId required");
        }
        title = title == null ? "" : title;
        body = body == null ? "" : body;
        parties = parties == null ? Set.of() : Set.copyOf(parties);
    }

    /** All text that contributes index terms. */
    public String indexedText() {
        StringBuilder sb = new StringBuilder();
        sb.append(title).append('\n').append(body);
        for (String p : parties) {
            sb.append('\n').append(p);
        }
        return sb.toString();
    }

    public String contentForStorage() {
        StringBuilder sb = new StringBuilder();
        sb.append(title).append('\n').append(body);
        return sb.toString();
    }
}
