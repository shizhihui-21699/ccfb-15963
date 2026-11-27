package org.lawfirm.dsse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Client state survives a restart, and the index is still searchable afterwards. */
class PersistenceTest {

    private static final org.lawfirm.dsse.zh.TermExtractor EXTRACTOR =
            org.lawfirm.dsse.zh.TermExtractor.createDefault();

    private static CaseDocument doc(String id, String body, String... parties) {
        return new CaseDocument(id, "title", body, Set.of(parties));
    }

    @Test
    void clientStateRoundTripsThroughDisk(@TempDir Path dir) throws Exception {
        FirmKeys keys = FirmKeys.generate();
        Server server = new Server(keys);
        ClientState state = new ClientState();
        SearchableEngine e = new SearchableEngine(keys, server, state, EXTRACTOR);
        e.index(doc("d1", "张伟借款", "张伟"));
        e.index(doc("d2", "李娜离婚", "李娜"));
        e.search("张伟", 10); // freezes some generations

        Path file = dir.resolve("client-state.bin");
        state.save(file);
        assertTrue(Files.size(file) < 64 * 1024, "client state should be small on disk");

        ClientState loaded = ClientState.load(file);
        SearchableEngine e2 = new SearchableEngine(keys, server, loaded, EXTRACTOR);
        assertEquals(Set.of("d1"), ids(e2.search("张伟", 10)));
        assertEquals(Set.of("d2"), ids(e2.search("李娜", 10)));
        // New index writes from the restored client stay searchable.
        e2.index(doc("d3", "王芳借款", "王芳"));
        assertEquals(Set.of("d3"), ids(e2.search("王芳", 10)));
    }

    @Test
    void deleteAfterRestoreStillHidesTheDocument(@TempDir Path dir) throws Exception {
        FirmKeys keys = FirmKeys.generate();
        Server server = new Server(keys);
        ClientState state = new ClientState();
        SearchableEngine e = new SearchableEngine(keys, server, state, EXTRACTOR);
        e.index(doc("d1", "张伟借款", "张伟"));
        state.save(dir.resolve("s.bin"));

        ClientState loaded = ClientState.load(dir.resolve("s.bin"));
        SearchableEngine e2 = new SearchableEngine(keys, server, loaded, EXTRACTOR);
        e2.delete("d1");
        assertEquals(Set.of(), ids(e2.search("张伟", 10)));
    }

    private static Set<String> ids(List<CaseDocument> docs) {
        return docs.stream().map(CaseDocument::docId).collect(java.util.stream.Collectors.toSet());
    }
}
