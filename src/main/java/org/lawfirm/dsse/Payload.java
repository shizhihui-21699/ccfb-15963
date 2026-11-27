package org.lawfirm.dsse;

import org.lawfirm.dsse.crypto.Bytes;

/**
 * The plaintext an index entry encodes once the client decrypts it.
 *
 * <p>It is {@code docUid (8) || version (8) || op (1)} = 17 bytes. The server never sees it: each
 * entry is sealed under a per-entry key that the server does not hold.
 *
 * <p>{@code version} is a value from the firm's shared logical clock, so for a given document the
 * newest operation wins regardless of the order in which the server hands entries back, and a
 * re-indexed document always outranks an earlier delete.
 */
public record Payload(long docUid, long version, Op op) {

    public enum Op {
        ADD((byte) 1),
        DEL((byte) 2);

        private final byte code;

        Op(byte code) {
            this.code = code;
        }

        public byte code() {
            return code;
        }

        static Op fromCode(byte code) {
            return switch (code) {
                case 1 -> ADD;
                case 2 -> DEL;
                default -> throw new IllegalArgumentException("bad op code " + code);
            };
        }
    }

    public Payload {
        if (version < 0) {
            throw new IllegalArgumentException("negative version");
        }
    }

    public boolean isAdd() {
        return op == Op.ADD;
    }

    public byte[] encode() {
        byte[] out = new byte[17];
        System.arraycopy(Bytes.u64(docUid), 0, out, 0, 8);
        System.arraycopy(Bytes.u64(version), 0, out, 8, 8);
        out[16] = op.code();
        return out;
    }

    public static Payload decode(byte[] b) {
        if (b.length != 17) {
            throw new IllegalArgumentException("bad payload length " + b.length);
        }
        long uid = Bytes.readU64(b, 0);
        long version = Bytes.readU64(b, 8);
        return new Payload(uid, version, Op.fromCode(b[16]));
    }
}
