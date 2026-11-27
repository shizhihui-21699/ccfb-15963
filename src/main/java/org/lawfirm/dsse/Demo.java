package org.lawfirm.dsse;

import java.security.KeyPair;
import java.util.List;
import java.util.Set;
import org.lawfirm.dsse.crypto.Bytes;
import org.lawfirm.dsse.crypto.Ggm;

/**
 * A runnable demonstration of the whole system, printing exactly what the server can and cannot
 * see at each step. Run with {@code gradle run} or {@code java -cp ... org.lawfirm.dsse.Demo}.
 */
public final class Demo {

    private Demo() {
    }

    public static void main(String[] args) {
        System.out.println("=== 律师事务所加密检索（前向/后向隐私 DSSE）演示 ===\n");

        FirmKeys master = FirmKeys.generate();
        Firm firm = new Firm(master);
        KeyPair alice = firm.enroll("alice");
        KeyPair bob = firm.enroll("bob");
        System.out.println("律所成员: alice, bob —— 各自持有 X25519 私钥，仅被授予被包裹的主密钥。\n");

        FirmKeys aliceKeys = Firm.unlock(firm.member("alice"), alice.getPrivate());
        Server server = new Server(aliceKeys);
        ClientState sharedState = new ClientState();
        var extractor = org.lawfirm.dsse.zh.TermExtractor.createDefault();
        SearchableEngine engine = new SearchableEngine(aliceKeys, server, sharedState, extractor);

        System.out.println("-- 1. 建索引（每份文档的分词、同音、简繁归一都在客户端完成）");
        engine.index(new CaseDocument("CASE-001", "民间借贷纠纷",
                "原告张伟诉被告李娜，请求偿还借款本金及利息。", Set.of("张伟", "李娜")));
        engine.index(new CaseDocument("CASE-002", "房屋买卖合同纠纷",
                "原告王芳与被告陈强因房屋买卖合同产生争议。", Set.of("王芳", "陈强")));
        engine.index(new CaseDocument("CASE-003", "借款合同纠纷",
                "被告張偉（張三之子）涉及借款合同糾紛。", Set.of("張偉")));
        engine.index(new CaseDocument("CASE-004", "离婚纠纷",
                "原告李娜与被告赵磊离婚纠纷。", Set.of("李娜", "赵磊")));
        System.out.printf("   已索引 %d 份文档；服务器索引条目 %d 条；客户端状态 %d 字节%n%n",
                engine.liveDocumentCount(), engine.indexSize(),
                engine.serializedClientState().length);

        printServerView(server, engine);

        System.out.println("-- 2. 检索：'张伟'（文档为繁体「張偉」也应命中）");
        report("张伟", engine.search("张伟", 10));
        System.out.println("-- 3. 检索：'章薇'（同音字，zhāng wēi）");
        report("章薇", engine.search("章薇", 10));
        System.out.println("-- 4. 检索：'李娜 离婚'（两个词 AND）");
        report("李娜 离婚", engine.search("李娜 离婚", 10));

        System.out.println("-- 5. 修改 CASE-001 的当事人为孙丽");
        engine.modify(new CaseDocument("CASE-001", "民间借贷纠纷",
                "原告孙丽诉被告李娜，请求偿还借款本金及利息。", Set.of("孙丽", "李娜")));
        System.out.print("   修改后检索 '张伟': ");
        System.out.println(engine.search("张伟", 10).stream().map(CaseDocument::docId).toList());
        System.out.print("   修改后检索 '孙丽': ");
        System.out.println(engine.search("孙丽", 10).stream().map(CaseDocument::docId).toList());

        System.out.println("\n-- 6. 删除 CASE-002");
        engine.delete("CASE-002");
        System.out.print("   删除后检索 '王芳': ");
        System.out.println(engine.search("王芳", 10).stream().map(CaseDocument::docId).toList());

        System.out.println("\n-- 7. 前向隐私检查：某关键词被检索后，下一次新增的更新标签");
        System.out.println("   不可由已下发的检索令牌推出。");
        forwardPrivacyCheck(aliceKeys, server);

        System.out.println("\n-- 8. bob 用他自己的私钥解封主密钥后，可在同一索引上检索");
        FirmKeys bobKeys = Firm.unlock(firm.member("bob"), bob.getPrivate());
        SearchableEngine bobEngine = new SearchableEngine(bobKeys, server, sharedState, extractor);
        System.out.print("   bob 检索 '李娜': ");
        System.out.println(bobEngine.search("李娜", 10).stream().map(CaseDocument::docId).toList());

        System.out.println("\n演示结束。服务器自始至终只见到随机标签、密文条目与被包裹的文档密文。");
    }

    private static void report(String query, List<CaseDocument> docs) {
        System.out.printf("   '%s' -> %d 份: %s%n", query, docs.size(),
                docs.stream().map(CaseDocument::docId).toList());
    }

    /** Prints a few index entries to show they are indistinguishable random bytes. */
    private static void printServerView(Server server, SearchableEngine engine) {
        System.out.println("   服务器索引中的前 2 条（标签与条目都是密文）:");
        int n = 0;
        for (var e : server.index().pairs()) {
            byte[] label = e.getKey().bytes();
            byte[] entry = e.getValue();
            System.out.printf("     label=%s... (%d B)  entry=%s... (%d B)%n",
                    Bytes.hex(label).substring(0, 24), label.length,
                    Bytes.hex(entry).substring(0, 24), entry.length);
            if (++n >= 2) {
                break;
            }
        }
        System.out.println();
    }

    /** Shows the forward-privacy guarantee concretely on a live index. */
    private static void forwardPrivacyCheck(FirmKeys keys, Server server) {
        String term = "w:zw:前向隐私演示";
        ClientState st = new ClientState();
        var updater = new UpdateProtocol(keys, server, st);
        var searcher = new SearchProtocol(keys, server, st);
        for (int i = 0; i < 4; i++) {
            updater.insert(term, 1, i, Payload.Op.ADD);
        }
        TermState before = st.get(term);
        SearchProtocol.SearchToken token = searcher.buildTokens(term, before).get(0).token();
        // What the server could enumerate from the token it was given.
        Set<String> derivable = new java.util.HashSet<>();
        for (Ggm.Node node : token.cover()) {
            Ggm.expand(node, (idx, leaf) -> derivable.add(Bytes.hex(EntryCodec.label(token.locKey(), leaf))));
        }
        st.put(term, before.freeze()); // the search freezes the generation
        UpdateProtocol.UpdateToken next = updater.insert(term, 1, 4, Payload.Op.ADD);
        boolean predictable = derivable.contains(Bytes.hex(next.label()));
        System.out.printf("   检索令牌可推导 %d 个标签；检索后新增条目标签是否在其中: %s%n",
                derivable.size(), predictable ? "是（不安全！）" : "否（前向隐私成立）");
    }
}
