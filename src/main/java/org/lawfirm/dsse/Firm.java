package org.lawfirm.dsse;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.lawfirm.dsse.crypto.Bytes;
import org.lawfirm.dsse.crypto.KeyWrap;

/**
 * Multi-lawyer access to the firm's search key.
 *
 * <p>The firm has one master secret. It is never handed out in the clear; instead every member gets
 * their own X25519 key pair and a wrapped copy of the master under their public key. Any member can
 * therefore search, and adding or removing a member is a matter of adding or dropping their wrapped
 * copy - no document or index re-encryption, no shared password.
 *
 * <p>Two things are <em>firm-wide</em> rather than per-member and must be shared through the firm's
 * state store: the master (here, wrapped per member) and the {@link ClientState} that names each
 * keyword's current chain generation. Members write to the same index, so they must advance the
 * same counters; the state is tiny, encrypted at rest, and needs a lock or the database's
 * transaction around an update or a search. A lawyer who only ever searches can be given the
 * wrapped master and the current state without any further capability.
 *
 * <p>Removal is revocation of <em>future access</em>: a member who has already unwrapped the master
 * keeps it. For true revocation the firm rotates the master and re-wraps to the remaining members
 * (see {@link #rotate}); the old index then becomes unreadable to the removed member once the firm
 * finishes re-indexing under the new master.
 */
public final class Firm {

    private final FirmKeys keys;
    private final Map<String, Member> members = new LinkedHashMap<>();

    public Firm(FirmKeys keys) {
        this.keys = keys;
    }

    /** A lawyer in the firm. */
    public record Member(String name, PublicKey publicKey, KeyWrap.Wrapped wrappedMaster) {
    }

    /** Registers a new lawyer and hands back the key pair the lawyer must keep private. */
    public KeyPair enroll(String name) {
        if (members.containsKey(name)) {
            throw new IllegalArgumentException("member already enrolled: " + name);
        }
        KeyPair kp = KeyWrap.generateMemberKey();
        members.put(name, new Member(name, kp.getPublic(), keys.wrapTo(kp.getPublic())));
        return kp;
    }

    /** Wraps the master to an external public key (e.g. a member enrolled out of band). */
    public KeyWrap.Wrapped wrapTo(PublicKey member) {
        return keys.wrapTo(member);
    }

    /** A member's key material, as the firm's key register would hold it. */
    public Member member(String name) {
        Member m = members.get(name);
        if (m == null) {
            throw new IllegalArgumentException("unknown member: " + name);
        }
        return m;
    }

    public Map<String, Member> members() {
        return Collections.unmodifiableMap(members);
    }

    public int size() {
        return members.size();
    }

    /**
     * A member reconstructs the firm keys from their own private key. This is all a lawyer needs to
     * start searching: their private key plus the wrapped blob the firm published for them.
     */
    public static FirmKeys unlock(Member member, PrivateKey privateKey) {
        return FirmKeys.unwrap(privateKey, member.publicKey(), member.wrappedMaster());
    }

    /**
     * Rotates the master and re-wraps it to the given members, dropping everyone else. Returns the
     * new firm. Callers must re-index for the new master to take effect on existing data.
     */
    public Firm rotate(Iterable<String> keep) {
        FirmKeys fresh = FirmKeys.generate();
        Firm next = new Firm(fresh);
        for (String name : keep) {
            Member old = members.get(name);
            if (old != null) {
                next.members.put(name, new Member(name, old.publicKey(), fresh.wrapTo(old.publicKey())));
            }
        }
        return next;
    }

    public FirmKeys keys() {
        return keys;
    }

    /** Wipes the master copy held by this object. */
    public void close() {
        byte[] m = keys.master();
        Bytes.wipe(m);
    }
}
