package org.lawfirm.dsse;

import java.security.PrivateKey;
import java.security.PublicKey;
import org.lawfirm.dsse.crypto.Bytes;
import org.lawfirm.dsse.crypto.Kdf;
import org.lawfirm.dsse.crypto.KeyWrap;

/**
 * The firm's master secret and every key derived from it.
 *
 * <p>Everything is derived from one 256-bit master with domain separation, so the client stores a
 * single secret (plus the tiny per-keyword counters in {@link ClientState}) rather than a key per
 * document or per keyword.
 *
 * <p>Derivations (all HMAC-SHA256, {@code T} = the keyword string, {@code e} = chain generation,
 * {@code i} = chain index):
 * <ul>
 *   <li>{@code root(T,e)} - root of the GGM tree for keyword {@code T} in generation {@code e}.</li>
 *   <li>{@code locKey(T,e)} - key that turns a GGM leaf into the server-visible label {@code UT}.
 *       Handed to the server at search time; it is useless without the leaves.</li>
 *   <li>{@code valKey(T,e,i)} - key that encrypts the entry payload. Never leaves the client, which
 *       is why the server only ever sees ciphertext document identifiers.</li>
 *   <li>{@code docUid(docId)} - stable 64-bit pseudonym for a document.</li>
 *   <li>{@code docKey} - key for encrypting document contents.</li>
 * </ul>
 */
public final class FirmKeys {

    private static final int MASTER_BYTES = 32;

    private final byte[] master;

    private FirmKeys(byte[] master) {
        this.master = Bytes.copy(master);
    }

    public static FirmKeys generate() {
        return new FirmKeys(Bytes.random(MASTER_BYTES));
    }

    public static FirmKeys fromMaster(byte[] master) {
        if (master.length != MASTER_BYTES) {
            throw new IllegalArgumentException("master must be " + MASTER_BYTES + " bytes");
        }
        return new FirmKeys(master);
    }

    private static byte[] t(String term) {
        return Bytes.utf8(term);
    }

    public byte[] root(String term, long epoch) {
        return Kdf.prf(master, "ggm-root", t(term), Bytes.u64(epoch));
    }

    public byte[] locKey(String term, long epoch) {
        return Kdf.prf(master, "label", t(term), Bytes.u64(epoch));
    }

    public byte[] valKey(String term, long epoch, long index) {
        return Kdf.prf(master, "value", t(term), Bytes.u64(epoch), Bytes.u64(index));
    }

    /** Stable non-zero 64-bit document pseudonym. */
    public long docUid(String docId) {
        long v = org.lawfirm.dsse.crypto.Bytes.readU64(Kdf.prf(master, "doc-uid", t(docId)), 0);
        return v == 0 ? 1 : v;
    }

    public byte[] docKey() {
        return Kdf.prf(master, "doc-content");
    }

    /** The raw master, for wrapping to a new member. Callers should wrap, not store, it. */
    public byte[] master() {
        return Bytes.copy(master);
    }

    public KeyWrap.Wrapped wrapTo(PublicKey member) {
        return KeyWrap.wrap(member, master);
    }

    public static FirmKeys unwrap(PrivateKey memberPrivate, PublicKey memberPublic, KeyWrap.Wrapped wrapped) {
        return new FirmKeys(KeyWrap.unwrap(memberPrivate, memberPublic, wrapped));
    }

    /** Exposed for tests: a copy of the master. */
    byte[] masterCopy() {
        return Bytes.copy(master);
    }
}
