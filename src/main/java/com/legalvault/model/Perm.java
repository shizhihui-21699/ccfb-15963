package com.legalvault.model;

/**
 * 成员权限位。字符串约定：s=检索 i=入档 d=删除 a=管理。
 * <p>"多个律师共享检索权限"由成员注册 + 群组密钥封装实现；权限位只限定该成员能对云端做哪些操作。
 */
public record Perm(boolean search, boolean ingest, boolean delete, boolean admin) {
    public static final Perm ALL = new Perm(true, true, true, true);
    public static final Perm READ_ONLY = new Perm(true, false, false, false);
    public static final Perm LAWYER = new Perm(true, true, false, false);
    public static final Perm INGEST_ONLY = new Perm(false, true, false, false);

    public static Perm of(String spec) {
        String s = spec == null ? "" : spec.toLowerCase();
        return new Perm(s.contains("s"), s.contains("i"), s.contains("d"), s.contains("a"));
    }

    public String spec() {
        return (search ? "s" : "") + (ingest ? "i" : "") + (delete ? "d" : "") + (admin ? "a" : "");
    }

    public int bits() {
        return (search ? 1 : 0) | (ingest ? 2 : 0) | (delete ? 4 : 0) | (admin ? 8 : 0);
    }

    public static Perm fromBits(int b) {
        return new Perm((b & 1) != 0, (b & 2) != 0, (b & 4) != 0, (b & 8) != 0);
    }

    @Override
    public String toString() {
        return spec().isEmpty() ? "-" : spec();
    }
}
