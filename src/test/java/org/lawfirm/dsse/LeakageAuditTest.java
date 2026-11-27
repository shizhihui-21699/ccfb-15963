package org.lawfirm.dsse;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.lawfirm.dsse.crypto.Bytes;
import org.lawfirm.dsse.crypto.Ggm;

/**
 * A leakage audit driven through the real protocol. It records exactly what the server transacts
 * and asserts the three properties the design promises:
 *
 * <ol>
 *   <li><b>No plaintext</b>: no term, docId or docUid ever appears in a label or an entry.</li>
 *   <li><b>Forward privacy</b>: a label written after a search cannot be derived from the token the
 *       server was handed during that search.</li>
 *   <li><b>Backward privacy</b>: after a delete, searching the term again does not return the
 *       deleted document, even though the ciphertext entry is still present.</li>
 * </ol>
 */
class LeakageAuditTest {

    private static final org.lawfirm.dsse.zh.TermExtractor EXTRACTOR =
            org.lawfirm.dsse.zh.TermExtractor.createDefault();

    @Test
    void noIdentifierEverAppearsInServerState() {
        FirmKeys keys = FirmKeys.generate();
        Server server = new Server(keys);
        SearchableEngine e = new SearchableEngine(keys, server, new ClientState(), EXTRACTOR);
        CaseDocument doc = new CaseDocument("CASE-2024-777", "民间借贷纠纷",
                "原告张伟诉被告李娜", Set.of("张伟", "李娜"));
        e.index(doc);

        byte[][] needles = {
                Bytes.utf8("CASE-2024-777"),
                Bytes.utf8("张伟"),
                Bytes.utf8("民间借贷纠纷"),
                Bytes.u64(keys.docUid("CASE-2024-777")),
        };
        for (var pair : server.index().pairs()) {
            for (byte[] needle : needles) {
                assertFalse(contains(pair.getKey().bytes(), needle), "label contains plaintext");
                assertFalse(contains(pair.getValue(), needle), "entry contains plaintext");
            }
        }
    }

    @Test
    void forwardPrivacyAcrossRealisticSearchThenInsert() {
        FirmKeys keys = FirmKeys.generate();
        Server server = new Server(keys);
        ClientState state = new ClientState();
        SearchProtocol searcher = new SearchProtocol(keys, server, state);
        UpdateProtocol updater = new UpdateProtocol(keys, server, state);

        String term = EXTRACTOR.documentTerms("张伟").stream().filter(t -> t.startsWith("w:zw:"))
                .findFirst().orElseThrow();
        // Index five docs, search, then index five more.
        long[] first = {101, 102, 103, 104, 105};
        for (long uid : first) {
            updater.insert(term, uid, state.nextVersion(), Payload.Op.ADD);
        }
        TermState before = state.get(term);
        SearchProtocol.SearchToken token = searcher.buildTokens(term, before).get(0).token();

        Set<String> derivable = new HashSet<>();
        for (Ggm.Node node : token.cover()) {
            Ggm.expand(node, (idx, leaf) -> derivable.add(Bytes.hex(EntryCodec.label(token.locKey(), leaf))));
        }
        // Simulate the freeze the search performs, then the later inserts.
        state.put(term, before.freeze());
        long[] second = {201, 202, 203, 204, 205};
        List<UpdateProtocol.UpdateToken> later = new java.util.ArrayList<>();
        for (long uid : second) {
            later.add(updater.insert(term, uid, state.nextVersion(), Payload.Op.ADD));
        }
        for (UpdateProtocol.UpdateToken t : later) {
            assertFalse(derivable.contains(Bytes.hex(t.label())),
                    "a post-search insert must not be derivable from the earlier search token");
        }
    }

    @Test
    void backwardPrivacyHidesDeletedDocumentEvenThoughCiphertextRemains() {
        FirmKeys keys = FirmKeys.generate();
        Server server = new Server(keys);
        ClientState state = new ClientState();
        SearchProtocol searcher = new SearchProtocol(keys, server, state);
        UpdateProtocol updater = new UpdateProtocol(keys, server, state);
        String term = "w:zw:张伟";

        long live = 1;
        long doomed = 2;
        updater.insert(term, live, state.nextVersion(), Payload.Op.ADD);
        updater.insert(term, doomed, state.nextVersion(), Payload.Op.ADD);
        int indexSizeBeforeDelete = server.indexSize();
        assertTrue(searcher.termDocs(term).docs().contains(doomed));

        // Delete: append a tombstone. Nothing is physically removed from the index yet.
        updater.insert(term, doomed, state.nextVersion(), Payload.Op.DEL);
        assertTrue(server.indexSize() > indexSizeBeforeDelete,
                "a delete appends a tombstone rather than revealing a physical removal");

        Set<Long> after = searcher.termDocs(term).docs();
        assertFalse(after.contains(doomed), "the deleted document must not be returned");
        assertTrue(after.contains(live));
    }

    @Test
    void reAddThenDeleteWithinOneGenerationKeepsDocumentHidden() {
        // Both the re-add and the delete use the same clock value in this adversarial setup, so
        // only their within-generation order can decide the outcome; a delete must win.
        FirmKeys keys = FirmKeys.generate();
        Server server = new Server(keys);
        ClientState state = new ClientState();
        SearchProtocol searcher = new SearchProtocol(keys, server, state);
        UpdateProtocol updater = new UpdateProtocol(keys, server, state);
        String term = "w:zw:张伟";
        long uid = 55;
        long version = state.nextVersion();
        updater.insert(term, uid, version, Payload.Op.ADD);
        updater.insert(term, uid, version, Payload.Op.DEL);
        assertFalse(searcher.termDocs(term).docs().contains(uid));
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || needle.length > haystack.length) {
            return false;
        }
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }
}
