package org.lawfirm.dsse;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * The client's (firm's) search state: one {@link TermState} per indexed term, plus a single logical
 * clock.
 *
 * <p>This is the entirety of the secret bookkeeping the firm must keep between sessions. Its size
 * is proportional to the number of distinct index terms (tens of thousands for a large firm) plus
 * 64 bits, not to the number of documents, and it serialises to a small binary blob.
 *
 * <h2>The clock</h2>
 * Every write operation is stamped with a value from a strictly increasing counter. That stamp is
 * what lets the client decide which of two entries for the same document is newer, including after
 * a document is deleted and later re-indexed: the re-indexed version is always larger than the
 * delete that preceded it, so the delete cannot shadow it. One shared counter is enough, and it is
 * the only mutable global state besides the per-term chain positions.
 *
 * <h2>Sharing between lawyers</h2>
 * All members write to one index, so they must advance the same counters. The state is therefore
 * held in the firm's shared, encrypted store and every read-modify-write must take a lock (or a
 * database transaction). The blob is small enough that this is a cheap operation.
 */
public final class ClientState {

    private static final int MAGIC = 0x44535345; // "DSSE"
    private static final int VERSION = 3;

    private final Map<String, TermState> terms = new HashMap<>();
    private long clock;

    public TermState get(String term) {
        return terms.get(term);
    }

    public TermState getOrEmpty(String term) {
        return terms.getOrDefault(term, TermState.empty());
    }

    public void put(String term, TermState state) {
        terms.put(term, state);
    }

    public boolean contains(String term) {
        return terms.containsKey(term);
    }

    public Set<String> terms() {
        return terms.keySet();
    }

    public int termCount() {
        return terms.size();
    }

    /** Returns the next strictly increasing version stamp. */
    public synchronized long nextVersion() {
        return ++clock;
    }

    /** The last version stamp handed out, or 0 if none. */
    public long currentVersion() {
        return clock;
    }

    public void setClock(long value) {
        if (value < clock) {
            throw new IllegalArgumentException("clock cannot go backwards");
        }
        clock = value;
    }

    public long totalEntries() {
        long n = 0;
        for (TermState t : terms.values()) {
            n += t.currentCount();
            for (long c : t.finishedCounts().values()) {
                n += c;
            }
        }
        return n;
    }

    public ClientState copy() {
        ClientState c = new ClientState();
        c.terms.putAll(terms);
        c.clock = clock;
        return c;
    }

    public byte[] toBytes() {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bos);
            out.writeInt(MAGIC);
            out.writeInt(VERSION);
            out.writeLong(clock);
            out.writeInt(terms.size());
            for (Map.Entry<String, TermState> e : terms.entrySet()) {
                byte[] t = e.getKey().getBytes(StandardCharsets.UTF_8);
                out.writeInt(t.length);
                out.write(t);
                TermState s = e.getValue();
                out.writeLong(s.currentEpoch());
                out.writeLong(s.currentCount());
                out.writeInt(s.finishedCounts().size());
                for (Map.Entry<Long, Long> f : s.finishedCounts().entrySet()) {
                    out.writeLong(f.getKey());
                    out.writeLong(f.getValue());
                }
            }
            out.flush();
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static ClientState fromBytes(byte[] data) {        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            if (in.readInt() != MAGIC) {
                throw new IllegalArgumentException("not a client-state blob");
            }
            int ver = in.readInt();
            if (ver != VERSION) {
                throw new IllegalArgumentException("unsupported client-state version " + ver);
            }
            ClientState c = new ClientState();
            c.clock = in.readLong();
            int n = in.readInt();
            for (int i = 0; i < n; i++) {
                byte[] t = new byte[in.readInt()];
                in.readFully(t);
                long epoch = in.readLong();
                long count = in.readLong();
                int f = in.readInt();
                TreeMap<Long, Long> finished = new TreeMap<>();
                for (int j = 0; j < f; j++) {
                    finished.put(in.readLong(), in.readLong());
                }
                c.terms.put(new String(t, StandardCharsets.UTF_8), new TermState(epoch, count, finished));
            }
            return c;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Writes the state to a file (in production this file must itself be encrypted at rest). */
    public void save(java.nio.file.Path path) {
        try {
            java.nio.file.Files.write(path, toBytes());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static ClientState load(java.nio.file.Path path) {
        try {
            return fromBytes(java.nio.file.Files.readAllBytes(path));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
