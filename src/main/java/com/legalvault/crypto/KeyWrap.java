package com.legalvault.crypto;

import javax.crypto.KeyAgreement;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * X25519 密钥协商 + ECIES 风格的密钥封装。
 * <p>用于把群组密钥 GK 分别封送给每位律师：云服务端只存封装结果，
 * 没有对应私钥就无法解出 GK，从而实现"多名律师共享检索权限"。
 */
public final class KeyWrap {
    /** 封装结果：临时公钥(X.509) || AES-GCM(会话密钥, GK)。 */
    public record Envelope(byte[] ephemeralPublic, byte[] ciphertext) {}

    private KeyWrap() {}

    public static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("X25519").generateKeyPair();
        } catch (Exception e) {
            throw new CryptoException("X25519 不可用", e);
        }
    }

    private static byte[] agree(PrivateKey priv, PublicKey pub) {
        try {
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(priv);
            ka.doPhase(pub, true);
            return ka.generateSecret();
        } catch (Exception e) {
            throw new CryptoException("X25519 协商失败", e);
        }
    }

    /**
     * 把 groupKey 封送给 recipientPub。
     *
     * @param context 绑定上下文（gid|epoch|uid），作为 AAD 防止封装被移植到别的群组/成员
     */
    public static Envelope wrap(PublicKey recipientPub, byte[] groupKey, byte[] context) {
        KeyPair eph = generate();
        byte[] shared = agree(eph.getPrivate(), recipientPub);
        byte[] kek = Hkdf.derive(shared, "legalvault/gk-wrap/v1", 32);
        byte[] ct = Aead.seal(kek, groupKey, Bytes.lp(context, eph.getPublic().getEncoded()));
        Bytes.wipe(shared);
        Bytes.wipe(kek);
        return new Envelope(eph.getPublic().getEncoded(), ct);
    }

    public static byte[] unwrap(PrivateKey recipientPriv, Envelope env, byte[] context) {
        PublicKey ephPub;
        try {
            ephPub = KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(env.ephemeralPublic()));
        } catch (Exception e) {
            throw new CryptoException("临时公钥解析失败", e);
        }
        byte[] shared = agree(recipientPriv, ephPub);
        byte[] kek = Hkdf.derive(shared, "legalvault/gk-wrap/v1", 32);
        try {
            return Aead.open(kek, env.ciphertext(), Bytes.lp(context, env.ephemeralPublic()));
        } finally {
            Bytes.wipe(shared);
            Bytes.wipe(kek);
        }
    }

    public static byte[] encodePublic(PublicKey pub) {
        return pub.getEncoded();
    }

    public static byte[] encodePrivate(PrivateKey priv) {
        return priv.getEncoded();
    }

    public static PublicKey decodePublic(byte[] enc) {
        try {
            return KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(enc));
        } catch (Exception e) {
            throw new CryptoException("X25519 公钥解析失败", e);
        }
    }

    public static PrivateKey decodePrivate(byte[] enc) {
        try {
            return KeyFactory.getInstance("X25519").generatePrivate(new PKCS8EncodedKeySpec(enc));
        } catch (Exception e) {
            throw new CryptoException("X25519 私钥解析失败", e);
        }
    }
}
