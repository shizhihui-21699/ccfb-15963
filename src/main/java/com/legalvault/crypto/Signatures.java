package com.legalvault.crypto;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/** Ed25519 签名：用于验证律师身份、请求防篡改与审计链。 */
public final class Signatures {
    private Signatures() {}

    public static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (Exception e) {
            throw new CryptoException("Ed25519 不可用", e);
        }
    }

    public static byte[] sign(PrivateKey priv, byte[] message) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(priv);
            s.update(message);
            return s.sign();
        } catch (Exception e) {
            throw new CryptoException("签名失败", e);
        }
    }

    public static boolean verify(PublicKey pub, byte[] message, byte[] sig) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(pub);
            s.update(message);
            return s.verify(sig);
        } catch (Exception e) {
            return false;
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
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(enc));
        } catch (Exception e) {
            throw new CryptoException("Ed25519 公钥解析失败", e);
        }
    }

    public static PrivateKey decodePrivate(byte[] enc) {
        try {
            return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(enc));
        } catch (Exception e) {
            throw new CryptoException("Ed25519 私钥解析失败", e);
        }
    }

    public static String fingerprint(PublicKey pub) {
        return Bytes.hex(Bytes.sha256(pub.getEncoded())).substring(0, 16);
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
