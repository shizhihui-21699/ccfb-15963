package org.lawfirm.dsse;

import java.util.List;
import java.util.Map;
import org.lawfirm.dsse.crypto.Bytes;
import org.lawfirm.dsse.crypto.Ggm;

/**
 * Client half of the update protocol.
 *
 * <h2>Per-entry derivation</h2>
 * For keyword term {@code T}, generation {@code e}, index {@code i}:
 * <pre>
 *   leaf  = GGM.leaf(root(T,e), i)                  // client only, until a search freezes e
 *   label = HMAC(locKey(T,e), "ut" || leaf)         // stored on the server
 *   entry = AES-256-GCM(valKey(T,e,i)).seal(Payload(docUid, version, op))
 * </pre>
 *
 * <p>The server recomputes the label during a search from the constrained GGM key and {@code
 * locKey}; the per-entry key comes from an independent secret, so the server gets labels and
 * ciphertexts but never a document identifier.
 *
 * <h2>Generations</h2>
 * A chain is append-only. Once a keyword has been searched, the server holds a constrained key
 * covering {@code [0, c)}; if the client kept appending to the same root the server could evaluate
 * the next leaf and predict future labels, breaking forward privacy. So a searched keyword is
 * frozen and its later updates move to generation {@code e+1} with a fresh root. A generation also
 * rolls over after {@link #MAX_EVENTS_PER_GENERATION} entries.
 */
public final class UpdateProtocol {

    /**
     * Entries per generation before an automatic rollover. Set to the full GGM leaf space (2^24):
     * the depth already bounds a chain, and a rollover only adds a generation to every future
     * search of that term, so it should happen only on a search, not on a count.
     */
    public static final long MAX_EVENTS_PER_GENERATION = 1L << Ggm.DEPTH;

    private final FirmKeys keys;
    private final Server server;
    private final ClientState state;

    public UpdateProtocol(FirmKeys keys, Server server, ClientState state) {
        this.keys = keys;
        this.server = server;
        this.state = state;
    }

    /** An update as it appears on the wire: only a random-looking label and an opaque entry. */
    public record UpdateToken(byte[] label, byte[] entry) {
    }

    /**
     * A token computed but not yet applied. {@link #apply} sends it to the server and advances the
     * term's state, which is what lets a caller build a whole document's tokens before committing
     * any of them.
     */
    public final class PendingUpdate {
        private final String term;
        private final long epoch;
        private final long position;
        private final TermState resultState;
        private final UpdateToken token;

        private PendingUpdate(String term, long epoch, long position, TermState resultState,
                UpdateToken token) {
            this.term = term;
            this.epoch = epoch;
            this.position = position;
            this.resultState = resultState;
            this.token = token;
        }

        public UpdateToken token() {
            return token;
        }

        public String term() {
            return term;
        }

        public long epoch() {
            return epoch;
        }

        public long position() {
            return position;
        }

        public TermState resultState() {
            return resultState;
        }

        /** Sends the token to the server and advances the client's state for this term. */
        public void apply() {
            server.apply(token);
            state.put(term, resultState);
        }

        /** Applies only the state advance, for tests that replay a server transcript. */
        void applyStateOnly() {
            state.put(term, resultState);
        }
    }

    /** Computes the next token for {@code term} without touching state or the server. */
    public PendingUpdate prepare(String term, long docUid, long version, Payload.Op op) {
        TermState ts = state.getOrEmpty(term);
        long epoch = ts.currentEpoch();
        long position = ts.currentCount();
        TermState base = ts;
        if (position >= MAX_EVENTS_PER_GENERATION) {
            base = ts.freeze();
            epoch = base.currentEpoch();
            position = 0;
        }
        byte[] leaf = Ggm.leaf(keys.root(term, epoch), position);
        byte[] label = EntryCodec.label(keys.locKey(term, epoch), leaf);
        byte[] entry = EntryCodec.seal(keys, term, epoch, position, new Payload(docUid, version, op));
        return new PendingUpdate(term, epoch, position, base.append(), new UpdateToken(label, entry));
    }

    /** Builds and applies an update in one step. */
    public UpdateToken insert(String term, long docUid, long version, Payload.Op op) {
        PendingUpdate p = prepare(term, docUid, version, op);
        p.apply();
        return p.token();
    }

    public ClientState state() {
        return state;
    }

    /** Replays a previously recorded token stream into the client's state (for recovery tests). */
    public void replayStateOnly(List<PendingUpdate> tokens) {
        for (PendingUpdate t : tokens) {
            t.applyStateOnly();
        }
    }

    /** Wipes a key buffer once it is no longer needed. */
    static void wipe(byte[] b) {
        Bytes.wipe(b);
    }

    /** Exposed for diagnostics. */
    public Map<String, TermState> snapshot() {
        Map<String, TermState> m = new java.util.HashMap<>();
        for (String t : state.terms()) {
            m.put(t, state.get(t));
        }
        return m;
    }
}
