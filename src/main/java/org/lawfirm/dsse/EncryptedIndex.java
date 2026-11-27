package org.lawfirm.dsse;

import java.util.Iterator;
import java.util.Map;
import java.util.TreeMap;
import org.lawfirm.dsse.crypto.ByteKey;
import org.lawfirm.dsse.crypto.Bytes;

/**
 * The encrypted index that lives on the (untrusted) server: a map from a 256-bit label {@code UT}
 * to an opaque 45-byte entry.
 *
 * <p>Both the label and the entry are computed by the client. To the server an insert is just a
 * random key and a random value; it cannot tell which keyword, which document, or whether the entry
 * relates to a keyword it has seen searched before. Search returns labels and entries only - never
 * plaintext identifiers.
 *
 * <p>A {@link TreeMap} keeps iteration deterministic, which makes storage files and the audit of
 * the leakable transcript reproducible.
 */
public final class EncryptedIndex {

    private final TreeMap<ByteKey, byte[]> entries = new TreeMap<>();

    /** Inserts a new entry; a repeated label is a protocol violation and is rejected. */
    public void insert(byte[] label, byte[] entry) {
        ByteKey k = new ByteKey(label);
        if (entries.putIfAbsent(k, Bytes.copy(entry)) != null) {
            throw new IllegalStateException("duplicate label " + k);
        }
    }

    /** Replaces an existing entry in place; the label must already be present (compaction). */
    public void replace(byte[] label, byte[] entry) {
        ByteKey k = new ByteKey(label);
        if (!entries.containsKey(k)) {
            throw new IllegalStateException("replace of missing label " + k);
        }
        entries.put(k, Bytes.copy(entry));
    }

    public void remove(byte[] label) {
        entries.remove(new ByteKey(label));
    }

    public byte[] get(byte[] label) {
        byte[] v = entries.get(new ByteKey(label));
        return v == null ? null : Bytes.copy(v);
    }

    public boolean contains(byte[] label) {
        return entries.containsKey(new ByteKey(label));
    }

    public int size() {
        return entries.size();
    }

    public long totalBytes() {
        long n = 0;
        for (Map.Entry<ByteKey, byte[]> e : entries.entrySet()) {
            n += e.getKey().length() + e.getValue().length;
        }
        return n;
    }

    /** Read-only view over the stored (label, entry) pairs. */
    public Iterable<Map.Entry<ByteKey, byte[]>> pairs() {
        return entries.entrySet();
    }

    public Iterator<Map.Entry<ByteKey, byte[]>> iterator() {
        return entries.entrySet().iterator();
    }
}
