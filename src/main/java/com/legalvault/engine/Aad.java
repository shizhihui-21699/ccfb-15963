package com.legalvault.engine;

import com.legalvault.crypto.Bytes;

/** 各类密文的 AAD 构造器：把密文绑定到其所在位置，抵御云端搬移/重放。 */
public final class Aad {
    private Aad() {}

    public static byte[] entry(byte[] label, int epoch) {
        return Bytes.lp(Bytes.utf8("lv/entry-aad/v1"), label, Bytes.u32(epoch));
    }

    public static byte[] doc(byte[] docId, int epoch) {
        return Bytes.lp(Bytes.utf8("lv/doc-aad/v1"), docId, Bytes.u32(epoch));
    }

    public static byte[] meta(byte[] docId, int epoch) {
        return Bytes.lp(Bytes.utf8("lv/meta-aad/v1"), docId, Bytes.u32(epoch));
    }

    public static byte[] envelope(int epoch, byte[] memberId) {
        return Bytes.lp(Bytes.utf8("lv/gk-wrap/v1"), Bytes.u32(epoch), memberId);
    }
}
