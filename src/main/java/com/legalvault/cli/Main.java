package com.legalvault.cli;

import com.legalvault.engine.Vault;
import com.legalvault.model.*;
import com.legalvault.server.*;
import com.legalvault.server.ServerModel.*;
import com.legalvault.util.Json;

import java.io.Console;
import java.nio.file.Path;
import java.util.*;

/**
 * 命令行入口。演示与运维用：建库、登记律师、入档、检索、删除、压实、查看云端口径统计。
 * <p>口令通过控制台交互读取；非交互环境可用环境变量 {@code LEGALVAULT_PASSPHRASE}。
 */
public final class Main {
    public static void main(String[] args) {
        try {
            run(args);
        } catch (Exception e) {
            System.err.println("错误: " + e.getMessage());
            if (System.getenv("LEGALVAULT_DEBUG") != null) e.printStackTrace();
            System.exit(1);
        }
    }

    private static void run(String[] args) {
        if (args.length == 0) {
            usage();
            return;
        }
        String cmd = args[0];
        Map<String, String> opts = parseOpts(args);
        Path db = Path.of(opt(opts, "db", "data/cloud.db"));
        Path keyFile = Path.of(opt(opts, "key", "data/member.lvkey"));

        switch (cmd) {
            case "init" -> init(db, keyFile, opts);
            case "add-member" -> addMember(db, keyFile, opts);
            case "add" -> addDoc(db, keyFile, opts);
            case "search" -> search(db, keyFile, opts);
            case "delete" -> deleteDoc(db, keyFile, opts);
            case "compact" -> compact(db, keyFile);
            case "members" -> listMembers(db);
            case "stats" -> stats(db);
            case "help", "--help", "-h" -> usage();
            default -> throw new IllegalArgumentException("未知命令: " + cmd);
        }
    }

    // ---------------------------------------------------------------- 命令

    private static void init(Path db, Path keyFile, Map<String, String> opts) {
        String name = opt(opts, "name", "首席合伙人");
        boolean indexBody = opts.containsKey("index-body");
        try (SqliteStore store = new SqliteStore(db)) {
            Vault v = Vault.create(store, name, indexBody);
            LocalKeyFile.save(keyFile, new LocalKeyFile.Content(v.uid(), v.keys(),
                    v.keyRing().masterKey()), passphrase(true));
            System.out.println("已创建加密库: " + db);
            System.out.println("管理员密钥文件: " + keyFile + "（含主密钥，请妥善保管）");
            System.out.println("库标识: " + Bytes2.hex(v.uid()));
            System.out.println("客户端状态: " + v.clientStateBytes() + " 字节");
        }
    }

    private static void addMember(Path db, Path keyFile, Map<String, String> opts) {
        String name = require(opts, "name");
        String perm = opt(opts, "perm", "s");
        Path out = Path.of(opt(opts, "out", "data/" + safeName(name) + ".lvkey"));
        char[] pass = passphrase(true);
        try (SqliteStore store = new SqliteStore(db)) {
            Vault admin = openAdmin(store, keyFile);
            MemberKeys keys = MemberKeys.generate();
            admin.addMember(name, Perm.of(perm), keys);
            LocalKeyFile.save(out, new LocalKeyFile.Content(admin.uid(), keys, null), pass);
            System.out.printf("已登记律师「%s」，权限 %s，密钥文件 %s%n", name, Perm.of(perm), out);
        }
    }

    private static void addDoc(Path db, Path keyFile, Map<String, String> opts) {
        String title = require(opts, "title");
        List<String> parties = Arrays.asList(opt(opts, "parties", "").split("[,，]"));
        String caseNo = opt(opts, "case", "");
        String cause = opt(opts, "cause", "");
        String body = opts.containsKey("body-file")
                ? readFile(Path.of(opts.get("body-file")))
                : opt(opts, "body", "");
        char[] pass = passphrase(false);
        try (SqliteStore store = new SqliteStore(db)) {
            Vault v = openMember(store, keyFile, pass);
            byte[] id = v.add(new Document(title, caseNo, parties, cause, body, Map.of()));
            v.flush();
            System.out.println("已入档，文档标识: " + Bytes2.hex(id));
        }
    }

    private static void search(Path db, Path keyFile, Map<String, String> opts) {
        String q = require(opts, "q");
        char[] pass = passphrase(false);
        try (SqliteStore store = new SqliteStore(db)) {
            Vault v = openMember(store, keyFile, pass);
            long t0 = System.nanoTime();
            List<SearchHit> hits = v.search(q);
            long ms = (System.nanoTime() - t0) / 1_000_000;
            var out = Json.obj();
            out.put("query", q);
            out.put("count", hits.size());
            out.put("elapsedMs", ms);
            var arr = Json.arr();
            for (SearchHit h : hits) {
                var o = Json.obj();
                o.put("docId", h.docIdHex());
                o.put("title", h.title());
                o.put("caseNo", h.caseNo());
                o.put("cause", h.cause());
                var ps = Json.arr();
                for (String p : h.parties()) ps.add(p);
                o.set("parties", ps);
                o.put("version", h.version());
                arr.add(o);
            }
            out.set("hits", arr);
            System.out.println(Json.write(out));
        }
    }

    private static void deleteDoc(Path db, Path keyFile, Map<String, String> opts) {
        String idHex = require(opts, "id");
        char[] pass = passphrase(false);
        try (SqliteStore store = new SqliteStore(db)) {
            Vault v = openMember(store, keyFile, pass);
            v.delete(Bytes2.unhex(idHex));
            System.out.println("已删除: " + idHex);
        }
    }

    private static void compact(Path db, Path keyFile) {
        char[] pass = passphrase(false);
        try (SqliteStore store = new SqliteStore(db)) {
            Vault v = openMember(store, keyFile, pass);
            long batch = v.compactIndex();
            System.out.println("索引压实完成，新批次: " + batch);
        }
    }

    private static void listMembers(Path db) {
        try (SqliteStore store = new SqliteStore(db)) {
            if (store.vault() == null) throw new IllegalStateException("库不存在，请先 init");
            var arr = Json.arr();
            for (MemberRow m : store.members()) {
                var o = Json.obj();
                o.put("memberId", Bytes2.hex(m.memberId()));
                o.put("name", m.displayName());
                o.put("perms", Perm.fromBits(m.perms()).toString());
                o.put("revoked", m.revoked());
                arr.add(o);
            }
            System.out.println(Json.write(arr));
        }
    }

    private static void stats(Path db) {
        try (SqliteStore store = new SqliteStore(db)) {
            Stats s = store.stats();
            var o = Json.obj();
            o.put("batches", s.batches());
            o.put("entries", s.entries());
            o.put("docs", s.docs());
            o.put("members", s.members());
            o.put("epoch", s.epoch());
            System.out.println(Json.write(o));
        }
    }

    // ---------------------------------------------------------------- 辅助

    /** 管理员打开：用密钥文件中的主密钥重建各世代群组密钥。 */
    private static Vault openAdmin(SqliteStore store, Path keyFile) {
        LocalKeyFile.Content c = LocalKeyFile.load(keyFile, passphrase(false));
        Vault v = Vault.open(store, c.keys(), false);
        if (c.masterKeyOrNull() == null) throw new IllegalStateException("该密钥文件不含主密钥，无法执行管理操作");
        v.keyRing().setMasterKey(c.masterKeyOrNull());
        int cur = store.vault().epoch();
        if (!v.keyRing().has(cur)) {
            v.keyRing().putEpoch(cur, com.legalvault.engine.KeyDerivation.groupKey(
                    c.masterKeyOrNull(), c.uid(), cur));
        }
        return v;
    }

    private static Vault openMember(SqliteStore store, Path keyFile, char[] pass) {
        LocalKeyFile.Content c = LocalKeyFile.load(keyFile, pass);
        return Vault.open(store, c.keys(), false);
    }

    private static char[] passphrase(boolean confirm) {
        String env = System.getenv("LEGALVAULT_PASSPHRASE");
        if (env != null && !env.isEmpty()) return env.toCharArray();
        Console console = System.console();
        if (console == null) throw new IllegalStateException("非交互环境需设置 LEGALVAULT_PASSPHRASE");
        char[] p = console.readPassword("口令: ");
        if (confirm) {
            char[] again = console.readPassword("再次输入口令: ");
            if (!Arrays.equals(p, again)) throw new IllegalArgumentException("两次口令不一致");
        }
        return p;
    }

    private static String readFile(Path p) {
        try {
            return java.nio.file.Files.readString(p);
        } catch (java.io.IOException e) {
            throw new IllegalArgumentException("读取文件失败: " + p);
        }
    }

    private static String safeName(String s) {
        return s.replaceAll("[^\\p{L}\\p{N}_-]", "_");
    }

    private static Map<String, String> parseOpts(String[] args) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (!a.startsWith("--")) continue;
            String name = a.substring(2);
            if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                m.put(name, args[++i]);
            } else {
                m.put(name, "true");
            }
        }
        return m;
    }

    private static String opt(Map<String, String> m, String k, String def) {
        return m.getOrDefault(k, def);
    }

    private static String require(Map<String, String> m, String k) {
        String v = m.get(k);
        if (v == null) throw new IllegalArgumentException("缺少参数 --" + k);
        return v;
    }

    private static void usage() {
        System.out.println("""
                legalvault —— 具有前向隐私的动态可搜索加密（中文案卷）

                用法: legalvault <命令> [选项]

                命令:
                  init        建库并生成管理员密钥文件
                              --name <姓名> [--index-body] [--db <路径>] [--key <路径>]
                  add-member  登记律师并导出其密钥文件
                              --name <姓名> --perm <s|i|d|a 组合> [--out <路径>]
                  add         入档一份文书
                              --title <标题> [--parties <甲,乙>] [--case <案号>]
                              [--cause <案由>] [--body <正文>] [--body-file <文件>]
                  search      检索（多词空格分隔，为"与"关系）
                              --q <查询词>
                  delete      删除（--id <文档标识>）
                  compact     索引压实
                  members     列出成员
                  stats       云端口径统计

                通用选项: --db <云端库路径, 默认 data/cloud.db>  --key <密钥文件, 默认 data/member.lvkey>
                口令: 交互输入，或设置环境变量 LEGALVAULT_PASSPHRASE
                """);
    }

    /** 简单的十六进制工具，避免 CLI 依赖 crypto 包内部类。 */
    static final class Bytes2 {
        private Bytes2() {}
        static String hex(byte[] b) { return com.legalvault.crypto.Bytes.hex(b); }
        static byte[] unhex(String s) { return com.legalvault.crypto.Bytes.unhex(s); }
    }
}
