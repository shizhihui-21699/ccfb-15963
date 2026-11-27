package org.lawfirm.dsse;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import org.lawfirm.dsse.crypto.AesGcm;
import org.lawfirm.dsse.crypto.Bytes;

/**
 * Server-side storage of encrypted document blobs, keyed by the client-chosen pseudonym.
 *
 * <p>The server holds one opaque blob per live document and cannot read it, cannot tell which case
 * it belongs to, and cannot serve a deleted document because the blob is removed on delete. The
 * blob is bound to its pseudonym as associated data, so one document's ciphertext cannot be swapped
 * under another's key.
 */
public final class DocumentStore {

    private final byte[] docKey;
    private final Map<Long, Stored> blobs = new HashMap<>();

    public DocumentStore(FirmKeys keys) {
        this.docKey = keys.docKey();
    }

    private record Stored(byte[] nonce, byte[] sealed) {
    }

    /** Stores (or replaces) the blob for a pseudonym. */
    public void put(long docUid, CaseDocument doc, long version, Set<String> terms) {
        byte[] plain = DocBlob.encode(doc, version, terms);
        AesGcm.Sealed s = AesGcm.seal(docKey, plain, aad(docUid));
        blobs.put(docUid, new Stored(s.nonce(), s.ciphertext()));
    }

    /** Returns the decrypted document, or {@code null} if the pseudonym is unknown. */
    public DocBlob.Decoded get(long docUid) {
        Stored s = blobs.get(docUid);
        if (s == null) {
            return null;
        }
        byte[] plain = AesGcm.open(docKey, s.nonce(), s.sealed(), aad(docUid));
        return DocBlob.decode(plain);
    }

    public boolean contains(long docUid) {
        return blobs.containsKey(docUid);
    }

    public void remove(long docUid) {
        blobs.remove(docUid);
    }

    public int size() {
        return blobs.size();
    }

    public Set<Long> pseudonyms() {
        return Set.copyOf(blobs.keySet());
    }

    private static byte[] aad(long docUid) {
        return Bytes.concat(Bytes.utf8("dsse-doc-v1"), Bytes.u64(docUid));
    }

    /** Wipes the local copy of the document key. */
    public void close() {
        Bytes.wipe(docKey);
    }
}
