package org.lawfirm.dsse;

import java.util.Arrays;
import org.lawfirm.dsse.crypto.AesGcm;
import org.lawfirm.dsse.crypto.Bytes;
import org.lawfirm.dsse.crypto.Hmac;

/**
 * Seals and opens the opaque entry stored in the index.
 *
 * <p>An entry is {@code nonce(12) || AES-256-GCM(Payload, aad)} = 12 + 17 + 16 = 45 bytes. The
 * associated data binds the entry to its term, generation and index, so the server cannot move an
 * entry from one keyword or position to another without the client detecting it.
 */
final class EntryCodec {

    static final int ENTRY_BYTES = AesGcm.NONCE_BYTES + 17 + 16;

    private static final byte[] UT_PREFIX = Bytes.utf8("ut");

    private EntryCodec() {
    }

    static byte[] aad(String term, long epoch, long index) {
        return Bytes.concat(Bytes.utf8("dsse-entry-v1"), Bytes.utf8(term),
                Bytes.u64(epoch), Bytes.u64(index));
    }

    static byte[] seal(FirmKeys keys, String term, long epoch, long index, Payload payload) {
        byte[] key = keys.valKey(term, epoch, index);
        try {
            AesGcm.Sealed s = AesGcm.seal(key, payload.encode(), aad(term, epoch, index));
            return Bytes.concat(s.nonce(), s.ciphertext());
        } finally {
            Bytes.wipe(key);
        }
    }

    static Payload open(FirmKeys keys, String term, long epoch, long index, byte[] entry) {
        byte[] key = keys.valKey(term, epoch, index);
        try {
            byte[] nonce = Arrays.copyOfRange(entry, 0, AesGcm.NONCE_BYTES);
            byte[] ct = Arrays.copyOfRange(entry, AesGcm.NONCE_BYTES, entry.length);
            return Payload.decode(AesGcm.open(key, nonce, ct, aad(term, epoch, index)));
        } finally {
            Bytes.wipe(key);
        }
    }

    static byte[] label(byte[] locKey, byte[] leaf) {
        return Hmac.mac(locKey, UT_PREFIX, leaf);
    }
}
