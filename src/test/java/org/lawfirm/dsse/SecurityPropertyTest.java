package org.lawfirm.dsse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.lawfirm.dsse.crypto.Bytes;
import org.lawfirm.dsse.crypto.Ggm;

/**
 * Properties a curious server must not be able to break.
 *
 * <p>These operate at the protocol level so the assertions are about exactly what the server holds:
 * labels, opaque entries, and the tokens it is handed at search time.
 */
class SecurityPropertyTest {

    private static final String TERM = "w:zw:张伟";

    /** Builds a protocol pair over a fresh index, returning the pieces the server can see. */
    private static final class Rig {
        final FirmKeys keys = FirmKeys.generate();
        final EncryptedIndex index = new EncryptedIndex();
        final ClientState state = new ClientState();
        final Server server = new Server(keys, index);
        final UpdateProtocol updater = new UpdateProtocol(keys, server, state);
        final SearchProtocol searcher = new SearchProtocol(keys, server, state);
    }

    @Test
    void serverCannotPredictTheNextUpdateAfterASearch() {
        Rig r = new Rig();
        long uid = 42;
        for (int i = 0; i < 5; i++) {
            r.updater.insert(TERM, uid, i, Payload.Op.ADD);
        }
        // Server is handed a search token covering leaves 0..4.
        TermState before = r.state.get(TERM);
        List<SearchProtocol.Generation> gens = r.searcher.buildTokens(TERM, before);
        assertEquals(1, gens.size());
        SearchProtocol.SearchToken token = gens.get(0).token();
        assertEquals(5, token.count());

        // What the server can derive from that token: labels for exactly leaves 0..4.
        Set<String> derivable = new HashSet<>();
        List<Long> leaves = new ArrayList<>();
        for (Ggm.Node node : token.cover()) {
            Ggm.expand(node, (idx, leaf) -> {
                derivable.add(Bytes.hex(EntryCodec.label(token.locKey(), leaf)));
                leaves.add(idx);
            });
        }
        assertTrue(leaves.stream().allMatch(i -> i < 5), "cover must not reach leaf 5");

        // A sixth update arrives after the search.
        UpdateProtocol.UpdateToken next = r.updater.insert(TERM, uid, 5, Payload.Op.ADD);

        // Forward privacy: the server cannot have derived that label from the token it holds.
        assertFalse(derivable.contains(Bytes.hex(next.label())),
                "the post-search update label must not be derivable from the pre-update search token");

        // And it cannot even evaluate the tree at position 5, because the token has no leaf for it.
        assertFalse(leaves.contains(5L));
    }

    @Test
    void searchFreezesTheGenerationSoLabelsUseAFreshRoot() {
        Rig r = new Rig();
        r.updater.insert(TERM, 1, 0, Payload.Op.ADD);
        TermState s0 = r.state.get(TERM);
        assertEquals(0, s0.currentEpoch());
        r.searcher.termDocs(TERM);
        TermState s1 = r.state.get(TERM);
        assertEquals(1, s1.currentEpoch(), "a search must move the term to a new generation");
        assertEquals(0, s1.currentCount());
        // A subsequent update lands in the new generation, with a different locKey.
        UpdateProtocol.UpdateToken t = r.updater.insert(TERM, 2, 1, Payload.Op.ADD);
        assertNotNull(t.label());
        TermState s2 = r.state.get(TERM);
        assertEquals(1, s2.currentEpoch());
        assertEquals(1, s2.currentCount());
    }

    @Test
    void serverSeesNeitherTermNorDocumentIdentifiers() {
        Rig r = new Rig();
        String docId = "CASE-2024-000123";
        long uid = r.keys.docUid(docId);
        r.updater.insert(TERM, uid, 1, Payload.Op.ADD);
        r.updater.insert("w:py:zhang|wei", uid, 1, Payload.Op.ADD);

        byte[] termBytes = TERM.getBytes(StandardCharsets.UTF_8);
        byte[] idBytes = docId.getBytes(StandardCharsets.UTF_8);
        byte[] uidBytes = Bytes.u64(uid);

        for (var e : r.index.pairs()) {
            byte[] label = e.getKey().bytes();
            byte[] entry = e.getValue();
            assertFalse(contains(label, termBytes), "term leaked through a label");
            assertFalse(contains(entry, termBytes), "term leaked through an entry");
            assertFalse(contains(label, idBytes), "docId leaked through a label");
            assertFalse(contains(entry, idBytes), "docId leaked through an entry");
            assertFalse(contains(label, uidBytes), "docUid leaked through a label");
            assertFalse(contains(entry, uidBytes), "docUid leaked through an entry");
        }
    }

    @Test
    void deleteLeavesNoPlaintextAndHidesTheDocumentFromResults() {
        Rig r = new Rig();
        long uid = 7;
        r.updater.insert(TERM, uid, 1, Payload.Op.ADD);
        SearchProtocol.TermResult before = r.searcher.termDocs(TERM);
        assertEquals(Set.of(uid), before.docs());

        // Tombstone at a newer version.
        r.updater.insert(TERM, uid, 2, Payload.Op.DEL);
        SearchProtocol.TermResult after = r.searcher.termDocs(TERM);
        assertEquals(Set.of(), after.docs(), "a tombstoned document must not be returned");

        // A re-add with an even newer version brings it back.
        r.updater.insert(TERM, uid, 3, Payload.Op.ADD);
        assertEquals(Set.of(uid), r.searcher.termDocs(TERM).docs());
    }

    @Test
    void olderTombstoneDoesNotRemoveNewerAdd() {
        Rig r = new Rig();
        long uid = 9;
        // A stale delete for an older version must lose to the newer add.
        r.updater.insert(TERM, uid, 5, Payload.Op.ADD);
        r.updater.insert(TERM, uid, 3, Payload.Op.DEL);
        assertEquals(Set.of(uid), r.searcher.termDocs(TERM).docs());
    }

    @Test
    void constrainedKeyCannotReachBeyondItsCount() {
        Rig r = new Rig();
        for (int i = 0; i < 3; i++) {
            r.updater.insert(TERM, 100 + i, i, Payload.Op.ADD);
        }
        TermState ts = r.state.get(TERM);
        SearchProtocol.SearchToken token = r.searcher.buildTokens(TERM, ts).get(0).token();
        List<Long> leaves = new ArrayList<>();
        for (Ggm.Node node : token.cover()) {
            Ggm.expand(node, (idx, leaf) -> leaves.add(idx));
        }
        assertEquals(3, leaves.size());
        assertEquals(List.of(0L, 1L, 2L), leaves.stream().sorted().toList());
    }

    @Test
    void entriesAreBoundToTheirPosition() {
        Rig r = new Rig();
        r.updater.insert(TERM, 1, 1, Payload.Op.ADD);
        r.updater.insert(TERM, 2, 1, Payload.Op.ADD);
        TermState ts = r.state.get(TERM);
        SearchProtocol.Generation g = r.searcher.buildTokens(TERM, ts).get(0);
        List<byte[]> entries = r.searcher.serverFetch(g.token());
        assertEquals(2, entries.size());
        // Swapping two entries must fail authentication (they are bound to their position).
        List<byte[]> swapped = List.of(entries.get(1), entries.get(0));
        boolean detected;
        try {
            r.searcher.openGeneration(TERM, g, swapped);
            detected = false;
        } catch (RuntimeException ex) {
            detected = true;
        }
        // Document 1 and 2 are both ADDs at the same version, so swapping is semantically a no-op
        // for the result; the AEAD must still reject it. If it did not, the binding is broken.
        assertTrue(detected, "position binding must make a swap fail authentication");
    }

    @Test
    void missingEntryIsDetectedRatherThanSilentlyReturningPartialResults() {
        Rig r = new Rig();
        r.updater.insert(TERM, 1, 1, Payload.Op.ADD);
        r.updater.insert(TERM, 2, 1, Payload.Op.ADD);
        TermState ts = r.state.get(TERM);
        SearchProtocol.Generation g = r.searcher.buildTokens(TERM, ts).get(0);
        List<byte[]> entries = new ArrayList<>(r.searcher.serverFetch(g.token()));
        entries.remove(0);
        assertThrowsDetected(() -> r.searcher.openGeneration(TERM, g, entries));
    }

    private static void assertThrowsDetected(Runnable r) {
        boolean thrown;
        try {
            r.run();
            thrown = false;
        } catch (RuntimeException e) {
            thrown = true;
        }
        assertTrue(thrown, "expected the tampering to be detected");
    }

    @Test
    void emptyTermNeverMatches() {
        Rig r = new Rig();
        assertTrue(r.searcher.termDocs("w:zw:不存在").docs().isEmpty());
        assertNull(r.index.get(new byte[32]));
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
