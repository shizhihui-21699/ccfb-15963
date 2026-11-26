package com.legalvault.model;

import com.legalvault.crypto.Bytes;
import com.legalvault.crypto.KeyWrap;
import com.legalvault.crypto.Signatures;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;

/** 律师的身份密钥对：Ed25519 用于签名/身份，X25519 用于接收群组密钥封装。 */
public final class MemberKeys {
    private final KeyPair sign;
    private final KeyPair kx;

    public MemberKeys(KeyPair sign, KeyPair kx) {
        this.sign = sign;
        this.kx = kx;
    }

    public static MemberKeys generate() {
        return new MemberKeys(Signatures.generate(), KeyWrap.generate());
    }

    public PrivateKey signPrivate() {
        return sign.getPrivate();
    }

    public PublicKey signPublic() {
        return sign.getPublic();
    }

    public PrivateKey kxPrivate() {
        return kx.getPrivate();
    }

    public PublicKey kxPublic() {
        return kx.getPublic();
    }

    public byte[] signPubEnc() {
        return Signatures.encodePublic(sign.getPublic());
    }

    public byte[] kxPubEnc() {
        return KeyWrap.encodePublic(kx.getPublic());
    }

    public byte[] signPrivEnc() {
        return Signatures.encodePrivate(sign.getPrivate());
    }

    public byte[] kxPrivEnc() {
        return KeyWrap.encodePrivate(kx.getPrivate());
    }

    /** 成员标识 = 签名公钥的哈希前缀（16 字节），与显示名无关。 */
    public byte[] memberId() {
        return Bytes.sha256(Bytes.utf8("legalvault/member/v1"), signPubEnc()).length == 0
                ? new byte[16]
                : java.util.Arrays.copyOf(
                        Bytes.sha256(Bytes.utf8("legalvault/member/v1"), signPubEnc()), 16);
    }

    public static MemberKeys fromEncoded(byte[] signPriv, byte[] signPub, byte[] kxPriv, byte[] kxPub) {
        return new MemberKeys(
                new KeyPair(Signatures.decodePublic(signPub), Signatures.decodePrivate(signPriv)),
                new KeyPair(KeyWrap.decodePublic(kxPub), KeyWrap.decodePrivate(kxPriv)));
    }
}
