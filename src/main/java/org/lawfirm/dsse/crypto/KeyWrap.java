package org.lawfirm.dsse.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.KeyAgreement;

/**
 * Wraps a shared group secret to an individual lawyer's X25519 public key.
 *
 * <p>This is how "multiple lawyers share search permission" works: each lawyer holds an X25519 key
 * pair; the firm's search key is wrapped once per member. A member unwraps it with their private
 * key and can then generate search tokens. No long-lived secrets are shared between members.
 *
 * <p>Construction: ephemeral X25519 ECDH -> HKDF-SHA256 -> AES-256-GCM key wrap. The ephemeral
 * public key and the recipient public key are bound as associated data, so a wrapped blob cannot
 * be transplanted to another member.
 */
public final class KeyWrap {

    private static final String AAD_PREFIX = "dsse-kw-v1";

    private KeyWrap() {
    }

    public static KeyPair generateMemberKey() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("X25519");
            g.initialize(NamedParameterSpec.X25519);
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("X25519 unavailable", e);
        }
    }

    public record Wrapped(byte[] ephemeralPublic, byte[] nonce, byte[] ciphertext) {
    }

    public static Wrapped wrap(PublicKey recipient, byte[] secret) {
        try {
            byte[] recipientEnc = recipient.getEncoded();
            KeyPair ephemeral = generateEphemeral();
            byte[] ephemeralEnc = ephemeral.getPublic().getEncoded();
            byte[] wrappingKey = agree(ephemeral.getPrivate(), recipient, ephemeralEnc, recipientEnc);
            AesGcm.Sealed sealed = AesGcm.seal(wrappingKey, secret, aad(ephemeralEnc, recipientEnc));
            Bytes.wipe(wrappingKey);
            return new Wrapped(ephemeralEnc, sealed.nonce(), sealed.ciphertext());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("key wrap failed", e);
        }
    }

    public static byte[] unwrap(PrivateKey recipient, PublicKey recipientPublic, Wrapped wrapped) {
        try {
            PublicKey ephemeral = decodeX25519(wrapped.ephemeralPublic());
            byte[] recipientEnc = recipientPublic.getEncoded();
            byte[] wrappingKey = agree(recipient, ephemeral, wrapped.ephemeralPublic(), recipientEnc);
            byte[] secret = AesGcm.open(wrappingKey, wrapped.nonce(), wrapped.ciphertext(),
                    aad(wrapped.ephemeralPublic(), recipientEnc));
            Bytes.wipe(wrappingKey);
            return secret;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("key unwrap failed", e);
        }
    }

    private static KeyPair generateEphemeral() throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("X25519");
        g.initialize(NamedParameterSpec.X25519);
        return g.generateKeyPair();
    }

    private static byte[] agree(PrivateKey priv, PublicKey pub, byte[] epk, byte[] rpk)
            throws GeneralSecurityException {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(priv);
        ka.doPhase(pub, true);
        byte[] shared = ka.generateSecret();
        byte[] key = Kdf.hkdf(Bytes.sha256(Bytes.utf8(AAD_PREFIX), epk, rpk), shared, "dsse-keywrap", 32);
        Bytes.wipe(shared);
        return key;
    }

    private static byte[] aad(byte[] epk, byte[] rpk) {
        return Bytes.concat(Bytes.utf8(AAD_PREFIX), epk, rpk);
    }

    private static PublicKey decodeX25519(byte[] encoded) throws GeneralSecurityException {
        return KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(encoded));
    }
}
