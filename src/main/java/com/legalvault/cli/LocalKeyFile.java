package com.legalvault.cli;

import com.legalvault.crypto.*;
import com.legalvault.model.MemberKeys;
import com.legalvault.util.Codec;
import com.legalvault.util.Json;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.Set;

/**
 * 本地密钥文件：成员身份密钥 + （可选）库主密钥，用口令加密后落盘。
 * <p>文件里没有任何明文私钥；口令经 PBKDF2 派生 AES 密钥。
 * 主密钥只应保存在管理员手中；普通律师的文件只有身份密钥。
 */
public final class LocalKeyFile {
    private static final byte[] MAGIC = Bytes.utf8("LVLTKEY1");
    private static final int VERSION = 1;

    public record Content(byte[] uid, MemberKeys keys, byte[] masterKeyOrNull) {}

    private LocalKeyFile() {}

    public static void save(Path file, Content content, char[] password) {
        byte[] plain = new Codec()
                .bytes(content.uid())
                .bytes(content.keys().signPrivEnc())
                .bytes(content.keys().signPubEnc())
                .bytes(content.keys().kxPrivEnc())
                .bytes(content.keys().kxPubEnc())
                .bytes(content.masterKeyOrNull() == null ? new byte[0] : content.masterKeyOrNull())
                .toBytes();

        byte[] salt = Bytes.random(16);
        byte[] key = PasswordKdf.derive(password, salt, PasswordKdf.DEFAULT_ITERATIONS, 32);
        try {
            byte[] sealed = Aead.seal(key, plain, Bytes.lp(MAGIC, Bytes.u32(VERSION), salt));
            byte[] out = new byte[MAGIC.length + 4 + 4 + salt.length + sealed.length];
            int o = 0;
            System.arraycopy(MAGIC, 0, out, o, MAGIC.length); o += MAGIC.length;
            java.nio.ByteBuffer.wrap(out, o, 4).putInt(VERSION); o += 4;
            java.nio.ByteBuffer.wrap(out, o, 4).putInt(PasswordKdf.DEFAULT_ITERATIONS); o += 4;
            System.arraycopy(salt, 0, out, o, salt.length); o += salt.length;
            System.arraycopy(sealed, 0, out, o, sealed.length);
            writePrivate(file, out);
            Bytes.wipe(key);
            Bytes.wipe(plain);
        } catch (RuntimeException e) {
            Bytes.wipe(key);
            throw e;
        }
    }

    public static Content load(Path file, char[] password) {
        try {
            byte[] raw = Files.readAllBytes(file);
            if (raw.length < MAGIC.length + 8 + 16) throw new IllegalArgumentException("密钥文件损坏");
            for (int i = 0; i < MAGIC.length; i++) {
                if (raw[i] != MAGIC[i]) throw new IllegalArgumentException("不是 legalvault 密钥文件");
            }
            int o = MAGIC.length;
            int version = java.nio.ByteBuffer.wrap(raw, o, 4).getInt(); o += 4;
            int iterations = java.nio.ByteBuffer.wrap(raw, o, 4).getInt(); o += 4;
            if (version != VERSION) throw new IllegalArgumentException("不支持的密钥文件版本: " + version);
            byte[] salt = java.util.Arrays.copyOfRange(raw, o, o + 16); o += 16;
            byte[] sealed = java.util.Arrays.copyOfRange(raw, o, raw.length);
            byte[] key = PasswordKdf.derive(password, salt, iterations, 32);
            byte[] plain;
            try {
                plain = Aead.open(key, sealed, Bytes.lp(MAGIC, Bytes.u32(VERSION), salt));
            } finally {
                Bytes.wipe(key);
            }
            Codec c = Codec.reader(plain);
            byte[] uid = c.bytes();
            byte[] signPriv = c.bytes();
            byte[] signPub = c.bytes();
            byte[] kxPriv = c.bytes();
            byte[] kxPub = c.bytes();
            byte[] mk = c.bytes();
            MemberKeys keys = MemberKeys.fromEncoded(signPriv, signPub, kxPriv, kxPub);
            Bytes.wipe(plain);
            Bytes.wipe(signPriv);
            Bytes.wipe(kxPriv);
            return new Content(uid, keys, mk.length == 0 ? null : mk);
        } catch (IOException e) {
            throw new IllegalStateException("读取密钥文件失败: " + e.getMessage(), e);
        }
    }

    private static void writePrivate(Path file, byte[] data) {
        try {
            if (file.getParent() != null) Files.createDirectories(file.getParent());
            Files.write(file, data);
            try {
                Set<PosixFilePermission> perms = EnumSet.of(PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE);
                Files.setPosixFilePermissions(file, perms);
            } catch (UnsupportedOperationException ignore) {
                // 非 POSIX 文件系统
            }
        } catch (IOException e) {
            throw new IllegalStateException("写入密钥文件失败: " + e.getMessage(), e);
        }
    }
}
