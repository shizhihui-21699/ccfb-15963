package org.lawfirm.dsse;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.lawfirm.dsse.crypto.Ggm;

/**
 * The untrusted server. It owns the encrypted index and the encrypted document blobs, and exposes
 * exactly the operations a real server would: apply an update token, answer a search token, store
 * or fetch a document blob by pseudonym.
 *
 * <p>Every method here is deliberately blind: it receives labels, ciphertexts and pseudonyms, and
 * returns labels, ciphertexts and pseudonyms. Nothing in this class can name a keyword or a case.
 */
public final class Server {

    private final EncryptedIndex index;
    private final DocumentStore docs;

    public Server(FirmKeys keys) {
        this(keys, new EncryptedIndex());
    }

    public Server(FirmKeys keys, EncryptedIndex index) {
        this.index = index;
        this.docs = new DocumentStore(keys);
    }

    // ---- index -------------------------------------------------------------------------

    /** Applies one update token. The server cannot tell which keyword or document it touches. */
    public void apply(UpdateProtocol.UpdateToken token) {
        index.insert(token.label(), token.entry());
    }

    /**
     * Answers a search token: walks every leaf the constrained key can reach, in ascending order,
     * and returns the entries found. The caller gets ciphertexts only.
     */
    public List<byte[]> fetch(SearchProtocol.SearchToken token) {
        List<byte[]> out = new ArrayList<>();
        for (Ggm.Node node : token.cover()) {
            Ggm.expand(node, (leafIndex, leafKey) ->
                    out.add(index.get(EntryCodec.label(token.locKey(), leafKey))));
        }
        // A dense chain returns a non-null entry for every leaf; keep nulls so the client can
        // detect a missing entry rather than silently receiving a shorter list.
        return out;
    }

    /** Fetches exactly the labels a caller names, for compaction bookkeeping. */
    public List<byte[]> fetchByLabels(List<byte[]> labels) {
        List<byte[]> out = new ArrayList<>(labels.size());
        for (byte[] l : labels) {
            out.add(index.get(l));
        }
        return out;
    }

    public void removeLabel(byte[] label) {
        index.remove(label);
    }

    public void insertEntry(byte[] label, byte[] entry) {
        index.insert(label, entry);
    }

    public boolean hasLabel(byte[] label) {
        return index.contains(label);
    }

    public int indexSize() {
        return index.size();
    }

    public EncryptedIndex index() {
        return index;
    }

    // ---- document blobs ----------------------------------------------------------------

    public void storeDocument(long docUid, CaseDocument doc, long version, Set<String> terms) {
        docs.put(docUid, doc, version, terms);
    }

    public DocBlob.Decoded getDocument(long docUid) {
        return docs.get(docUid);
    }

    public void removeDocument(long docUid) {
        docs.remove(docUid);
    }

    public boolean hasDocument(long docUid) {
        return docs.contains(docUid);
    }

    public int documentCount() {
        return docs.size();
    }

    public DocumentStore documents() {
        return docs;
    }
}
