package org.lawfirm.dsse;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.lawfirm.dsse.crypto.Bytes;
import org.lawfirm.dsse.crypto.Ggm;
import org.lawfirm.dsse.zh.TermExtractor;

/**
 * The client. Holds the firm keys, the shared {@link ClientState} and the Chinese language model;
 * talks to a {@link Server} only through encrypted labels, entries, tokens and pseudonyms.
 *
 * <p>Persistent state is just: {@link FirmKeys} (32 bytes, wrapped per member) and the
 * {@link ClientState} (one small record per distinct index term plus a 64-bit clock). The texts,
 * titles, terms and identifiers of documents live only inside the encrypted blobs on the server,
 * so the client does not keep a per-document map and any member can modify or delete a document
 * that another member indexed.
 *
 * <h2>Versioning</h2>
 * Every write operation takes a fresh value from the shared logical clock and stamps all of its
 * entries and its blob with it. The client's collapse keeps, per document, the entry with the
 * largest stamp. Because the clock is strictly increasing, a re-indexed document always outranks
 * the delete that preceded it, so it cannot be shadowed by an older tombstone; and a stale entry
 * for a superseded version always loses. This replaces a per-document version number, which would
 * fail precisely when a document is deleted and later re-added.
 *
 * <h2>Atomicity</h2>
 * Each operation computes all of its tokens before applying any, then applies them and writes the
 * blob. If token construction throws (e.g. an invalid document), the index and state are untouched.
 */
public final class SearchableEngine {

    private final FirmKeys keys;
    private final ClientState state;
    private final TermExtractor extractor;
    private final UpdateProtocol updater;
    private final SearchProtocol searcher;
    private final Server server;

    public SearchableEngine(FirmKeys keys) {
        this(keys, new Server(keys), new ClientState(), TermExtractor.createDefault());
    }

    public SearchableEngine(FirmKeys keys, Server server, ClientState state, TermExtractor extractor) {
        this.keys = keys;
        this.server = server;
        this.state = state;
        this.extractor = extractor;
        this.updater = new UpdateProtocol(keys, server, state);
        this.searcher = new SearchProtocol(keys, server, state);
    }

    // ---- writes ------------------------------------------------------------------------

    /** Indexes a new document. Fails if a live document with this id already exists. */
    public void index(CaseDocument doc) {
        long uid = keys.docUid(doc.docId());
        if (server.hasDocument(uid)) {
            throw new IllegalArgumentException("document already indexed: " + doc.docId());
        }
        write(doc, null);
    }

    /** Replaces a document's text; fails if the document is not currently live. */
    public void modify(CaseDocument doc) {
        DocBlob.Decoded old = fetchBlob(doc.docId());
        if (old == null) {
            throw new IllegalArgumentException("document not indexed: " + doc.docId());
        }
        write(doc, old);
    }

    /** Removes a document: a tombstone per term at a fresh version, then the blob is dropped. */
    public void delete(String docId) {
        DocBlob.Decoded old = fetchBlob(docId);
        if (old == null) {
            return;
        }
        long uid = keys.docUid(docId);
        long version = state.nextVersion();
        List<UpdateProtocol.PendingUpdate> pending = new ArrayList<>();
        for (String term : old.terms()) {
            pending.add(updater.prepare(term, uid, version, Payload.Op.DEL));
        }
        pending.forEach(UpdateProtocol.PendingUpdate::apply);
        server.removeDocument(uid);
    }

    private void write(CaseDocument doc, DocBlob.Decoded previous) {
        long uid = keys.docUid(doc.docId());
        long version = state.nextVersion();
        Set<String> newTerms = extractor.documentTerms(doc.indexedText());
        Set<String> oldTerms = previous == null ? Set.of() : previous.terms();

        // Compute every token before touching state or the server, for atomicity.
        List<UpdateProtocol.PendingUpdate> pending = new ArrayList<>();
        for (String t : oldTerms) {
            if (!newTerms.contains(t)) {
                pending.add(updater.prepare(t, uid, version, Payload.Op.DEL));
            }
        }
        for (String t : newTerms) {
            if (!oldTerms.contains(t)) {
                pending.add(updater.prepare(t, uid, version, Payload.Op.ADD));
            }
        }
        // Same-version re-adds: on a re-index after delete, all terms are new, so all are ADDs.
        pending.forEach(UpdateProtocol.PendingUpdate::apply);
        server.storeDocument(uid, doc, version, newTerms);
    }

    private DocBlob.Decoded fetchBlob(String docId) {
        return server.getDocument(keys.docUid(docId));
    }

    // ---- reads -------------------------------------------------------------------------

    /**
     * Free-text search. Returns the live matching documents at their newest version.
     * {@code limit <= 0} means no limit.
     */
    public List<CaseDocument> search(String query, int limit) {
        List<Set<String>> groups = extractor.queryGroups(query);
        SearchProtocol.SearchResult r = searcher.search(groups, query);
        List<CaseDocument> out = new ArrayList<>();
        for (Long uid : r.docs()) {
            DocBlob.Decoded d = server.getDocument(uid);
            if (d == null) {
                continue; // deleted between index fetch and blob fetch
            }
            out.add(d.document());
            if (limit > 0 && out.size() >= limit) {
                break;
            }
        }
        return out;
    }

    /** Documents matching a single already-normalized index term (diagnostics / tests). */
    public Set<Long> docsForTerm(String term) {
        return searcher.termDocs(term).docs();
    }

    public int liveDocumentCount() {
        return server.documentCount();
    }

    public int indexSize() {
        return server.indexSize();
    }

    public int termCount() {
        return state.termCount();
    }

    public byte[] serializedClientState() {
        return state.toBytes();
    }

    public ClientState clientState() {
        return state;
    }

    public Server server() {
        return server;
    }

    public FirmKeys keys() {
        return keys;
    }

    public TermExtractor extractor() {
        return extractor;
    }

    public SearchProtocol searcher() {
        return searcher;
    }

    /** Compacts a term; returns the net change in index size. */
    public int compact(String term) {
        TermState ts = state.get(term);
        if (ts == null || ts.finishedCounts().isEmpty()) {
            return 0;
        }
        List<SearchProtocol.Generation> gens = new ArrayList<>();
        for (Map.Entry<Long, Long> e : ts.finishedCounts().entrySet()) {
            long epoch = e.getKey();
            long count = e.getValue();
            gens.add(new SearchProtocol.Generation(epoch, new SearchProtocol.SearchToken(
                    keys.locKey(term, epoch), count, Ggm.cover(keys.root(term, epoch), count))));
        }
        List<List<byte[]>> responses = new ArrayList<>();
        for (SearchProtocol.Generation g : gens) {
            responses.add(searcher.serverFetch(g.token()));
        }
        int before = server.indexSize();
        SearchProtocol.Compaction plan = searcher.planCompaction(term, gens, responses);
        searcher.compactApply(plan);
        return server.indexSize() - before;
    }

    /** The version assigned when the document's blob was last written, or {@code null}. */
    public Long versionOf(String docId) {
        DocBlob.Decoded d = fetchBlob(docId);
        return d == null ? null : d.version();
    }

    /** The ids of all live documents, read back from the server-side blobs this client can open. */
    public Set<String> liveDocumentIds() {
        Set<String> out = new java.util.LinkedHashSet<>();
        for (long uid : server.documents().pseudonyms()) {
            DocBlob.Decoded d = server.getDocument(uid);
            if (d != null) {
                out.add(d.document().docId());
            }
        }
        return out;
    }

    /** A fingerprint of the client's persistent state, for leak checks in tests. */
    public String stateFingerprint() {
        return Bytes.hex(Bytes.sha256(state.toBytes()));
    }
}
