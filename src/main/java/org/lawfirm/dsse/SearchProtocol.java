package org.lawfirm.dsse;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import org.lawfirm.dsse.crypto.Ggm;

/**
 * Client half of the search protocol.
 *
 * <h2>What the server does with a token</h2>
 * For a token {@code (locKey, count, cover)} it enumerates every leaf the cover can reach, computes
 * {@code label = HMAC(locKey,"ut",leaf)}, looks the label up, and hands back the entry in ascending
 * leaf order. It learns neither the term, nor the document, nor whether anything matched.
 *
 * <h2>What the client does</h2>
 * It runs the same leaf enumeration, opens each entry with the per-entry key, keeps per document
 * the newest operation, and keeps only live {@code ADD}s. A tombstone newer than the last add
 * removes the document; a re-add with a higher version brings it back. That is what makes old
 * results vanish after a delete or a modify even though the server only saw ciphertexts.
 *
 * <h2>Forward privacy across searches</h2>
 * {@link #termDocs} builds the tokens for every generation first, then <em>freezes</em> the term so
 * later updates go to a fresh generation with an unrelated root. A token with {@code count=c} lets
 * the server evaluate exactly leaves {@code 0..c-1}; it cannot evaluate the next leaf, and after a
 * freeze the next leaf belongs to a different tree entirely.
 *
 * <h2>Compaction</h2>
 * A finished generation is re-read (same tokens) and rewritten into one clean generation holding
 * only the live entries, which bounds index growth as documents are modified or deleted.
 */
public final class SearchProtocol {

    private final FirmKeys keys;
    private final Server server;
    private final ClientState state;

    public SearchProtocol(FirmKeys keys, Server server, ClientState state) {
        this.keys = keys;
        this.server = server;
        this.state = state;
    }

    /**
     * A search token for one generation, as sent to the server.
     *
     * @param locKey key that maps GGM leaves to labels (useless without the leaves)
     * @param count  number of entries in the generation
     * @param cover  constrained GGM key covering exactly leaves {@code 0..count-1}
     */
    public record SearchToken(byte[] locKey, long count, List<Ggm.Node> cover) {
    }

    /** One generation's token plus the generation number it addresses. */
    public record Generation(long epoch, SearchToken token) {
    }

    /** Builds one token per generation of the term that has entries. */
    public List<Generation> buildTokens(String term, TermState ts) {
        List<Generation> out = new ArrayList<>();
        for (Map.Entry<Long, Long> e : ts.generations().entrySet()) {
            long epoch = e.getKey();
            long count = e.getValue();
            List<Ggm.Node> cover = Ggm.cover(keys.root(term, epoch), count);
            out.add(new Generation(epoch, new SearchToken(keys.locKey(term, epoch), count, cover)));
        }
        return out;
    }

    /** Server: fetch every entry a token can reach, in ascending leaf order (null if absent). */
    public List<byte[]> serverFetch(SearchToken token) {
        return server.fetch(token);
    }

    /**
     * Client: decrypt a generation from the server's response. A generation is dense (positions
     * {@code 0..count-1} all present; deletes are tombstones, not holes), so entry {@code j}
     * belongs to position {@code j}. A missing or tampered entry is surfaced rather than silently
     * returning partial results.
     */
    public List<Payload> openGeneration(String term, Generation gen, List<byte[]> entries) {
        long count = gen.token().count();
        if (entries.size() != count) {
            throw new IllegalStateException("generation " + gen.epoch() + " of '" + term
                    + "': expected " + count + " entries, got " + entries.size());
        }
        List<Payload> out = new ArrayList<>(entries.size());
        for (int i = 0; i < entries.size(); i++) {
            byte[] entry = entries.get(i);
            if (entry == null) {
                throw new IllegalStateException("generation " + gen.epoch() + " of '" + term
                        + "': missing entry at position " + i);
            }
            out.add(EntryCodec.open(keys, term, gen.epoch(), i, entry));
        }
        return out;
    }

    /**
     * Full search for a single term: build tokens, fetch and decrypt every generation, collapse to
     * the live set, then freeze the term for forward privacy.
     *
     * <p>{@link #buildTokens} returns generations in ascending order and each generation's entries
     * in append order, so folding them in that order makes the newest operation per document win
     * whenever versions are equal.
     */
    public TermResult termDocs(String term) {
        TermState ts = state.get(term);
        if (ts == null) {
            return new TermResult(term, Set.of(), 0);
        }
        Map<Long, Payload> live = new LinkedHashMap<>();
        int fetched = 0;
        for (Generation g : buildTokens(term, ts)) {
            List<byte[]> entries = serverFetch(g.token());
            fetched += entries.size();
            mergeGeneration(live, openGeneration(term, g, entries));
        }
        state.put(term, ts.freeze());
        return new TermResult(term, liveDocs(live), fetched);
    }

    /**
     * Free-text search. Each query word becomes a group of interchangeable index terms; a document
     * matches a word if it matches any term in the group, and matches the query if it matches every
     * word (AND).
     */
    public SearchResult search(List<Set<String>> wordGroups, String query) {
        if (wordGroups.isEmpty()) {
            return new SearchResult(query, Set.of(), Map.of(), 0);
        }
        int fetched = 0;
        Set<Long> candidates = null;
        Map<Long, Integer> perDocHits = new HashMap<>();
        for (Set<String> group : wordGroups) {
            Set<Long> groupDocs = new HashSet<>();
            for (String term : group) {
                TermResult r = termDocs(term);
                fetched += r.entriesFetched();
                groupDocs.addAll(r.docs());
            }
            for (Long uid : groupDocs) {
                perDocHits.merge(uid, 1, Integer::sum);
            }
            if (candidates == null) {
                candidates = new HashSet<>(groupDocs);
            } else {
                candidates.retainAll(groupDocs);
            }
            if (candidates.isEmpty()) {
                break;
            }
        }
        if (candidates == null) {
            candidates = Set.of();
        }
        Map<Long, Integer> hits = new HashMap<>();
        for (Long uid : candidates) {
            hits.put(uid, perDocHits.getOrDefault(uid, 0));
        }
        return new SearchResult(query, Set.copyOf(candidates), Map.copyOf(hits), fetched);
    }

    /**
     * Plans a compaction: given the server's responses for every finished generation, compute the
     * live entries and the tokens that rewrite them into the current generation. The client then
     * applies {@link Compaction#removeLabels()} and {@link Compaction#rewrites()} to the server.
     */
    public Compaction planCompaction(String term, List<Generation> generations,
            List<List<byte[]>> serverResponses) {
        TermState ts = state.get(term);
        if (ts == null || generations.isEmpty()) {
            return new Compaction(term, ts, List.of(), List.of());
        }
        Map<Long, Payload> live = new LinkedHashMap<>();
        for (int k = 0; k < generations.size(); k++) {
            mergeGeneration(live, openGeneration(term, generations.get(k), serverResponses.get(k)));
        }
        long epoch = ts.currentEpoch();
        long i = ts.currentCount();
        List<byte[]> removeLabels = new ArrayList<>();
        for (Generation g : generations) {
            for (Ggm.Node node : g.token().cover()) {
                Ggm.expand(node, (idx, leaf) ->
                        removeLabels.add(EntryCodec.label(g.token().locKey(), leaf)));
            }
        }
        List<Rewrite> rewrites = new ArrayList<>();
        for (Payload p : live.values()) {
            if (!p.isAdd()) {
                continue;
            }
            if (i >= UpdateProtocol.MAX_EVENTS_PER_GENERATION) {
                epoch++;
                i = 0;
            }
            byte[] leaf = Ggm.leaf(keys.root(term, epoch), i);
            rewrites.add(new Rewrite(EntryCodec.label(keys.locKey(term, epoch), leaf),
                    EntryCodec.seal(keys, term, epoch, i, p)));
            i++;
        }
        TermState after = new TermState(epoch, i, new TreeMap<>());
        return new Compaction(term, after, removeLabels, rewrites);
    }

    /** Applies a plan to the server and advances the term's state. */
    public void compactApply(Compaction c) {
        for (byte[] label : c.removeLabels()) {
            server.removeLabel(label);
        }
        for (Rewrite r : c.rewrites()) {
            server.insertEntry(r.label(), r.entry());
        }
        state.put(c.term(), c.after());
    }

    /** A planned compaction: labels to drop, entries to write, and the resulting term state. */
    public record Compaction(String term, TermState after, List<byte[]> removeLabels,
            List<Rewrite> rewrites) {
    }

    /** One entry written by compaction. */
    public record Rewrite(byte[] label, byte[] entry) {
    }

    /**
     * Folds one generation's payloads into the live map. Generations are processed oldest-first,
     * and within a generation entries are in append order, so among entries with the same version
     * the later one (higher generation, or later position) is the one that happened last. This is
     * what makes a delete appended after a re-add win, regardless of the version clock: a paper
     * deleted and then re-indexed starts a new generation, so its re-add lands later.
     */
    private void mergeGeneration(Map<Long, Payload> live, List<Payload> payloads) {
        for (Payload p : payloads) {
            Payload prev = live.get(p.docUid());
            if (prev == null || p.version() >= prev.version()) {
                live.put(p.docUid(), p);
            }
        }
    }

    private static Set<Long> liveDocs(Map<Long, Payload> live) {
        Set<Long> out = new HashSet<>();
        for (Payload p : live.values()) {
            if (p.isAdd()) {
                out.add(p.docUid());
            }
        }
        return out;
    }

    /** Result of a single-term search. */
    public record TermResult(String term, Set<Long> docs, int entriesFetched) {
    }

    /** Result of a free-text search. */
    public record SearchResult(String query, Set<Long> docs, Map<Long, Integer> matchedTerms,
            int entriesFetched) {
    }
}
