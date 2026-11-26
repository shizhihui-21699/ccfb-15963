package com.legalvault.testutil;

import com.legalvault.engine.Vault;
import com.legalvault.model.Document;
import com.legalvault.model.MemberKeys;
import com.legalvault.server.MemoryStore;
import com.legalvault.server.ServerModel.*;
import com.legalvault.server.SqliteStore;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/** 测试与演示共用的语料生成器和辅助方法。 */
public final class Fixtures {
    private Fixtures() {}

    public static final String[] SURNAMES = {
            "王", "李", "张", "刘", "陈", "杨", "黄", "赵", "吴", "周", "徐", "孙",
            "马", "朱", "胡", "郭", "何", "高", "林", "罗", "郑", "梁", "谢", "宋"};
    public static final String[] GIVEN = {
            "伟", "芳", "娜", "敏", "静", "丽", "强", "磊", "军", "洋", "勇", "艳",
            "杰", "娟", "涛", "明", "超", "秀英", "霞", "平", "刚", "桂英", "建华", "文"};
    public static final String[] CAUSES = {
            "民间借贷纠纷", "买卖合同纠纷", "房屋买卖合同纠纷", "机动车交通事故责任纠纷",
            "劳动争议", "离婚纠纷", "遗嘱继承纠纷", "建设工程施工合同纠纷", "物业服务合同纠纷",
            "金融借款合同纠纷", "股权转让纠纷", "名誉权纠纷", "医疗损害责任纠纷", "不当得利纠纷"};
    public static final String[] COURTS = {"北京市朝阳区", "上海市浦东新区", "广东省深圳市南山区", "浙江省杭州市西湖区", "江苏省南京市鼓楼区"};

    public static String randomName(Random r, int idx) {
        return SURNAMES[r.nextInt(SURNAMES.length)] + GIVEN[r.nextInt(GIVEN.length)]
                + (idx % 7 == 0 ? GIVEN[r.nextInt(GIVEN.length)] : "");
    }

    public static String caseNo(Random r, int year) {
        return "（" + year + "）京" + String.format("%04d", 1000 + r.nextInt(8000)) + "民初" + (1 + r.nextInt(9999)) + "号";
    }

    public static Document randomDoc(Random r, int i) {
        String plaintiff = randomName(r, i);
        String defendant = randomName(r, i + 1);
        String cause = CAUSES[r.nextInt(CAUSES.length)];
        String court = COURTS[r.nextInt(COURTS.length)];
        String title = plaintiff + "与" + defendant + cause + "一审民事判决书";
        String body = "原告" + plaintiff + "与被告" + defendant + cause + "一案，本院于" + (2020 + r.nextInt(4))
                + "年受理后，依法适用普通程序，公开开庭进行了审理。原告" + plaintiff
                + "向本院提出诉讼请求：判令被告偿还借款本金及利息。本院认为，合法的借贷关系受法律保护。"
                + "依照《中华人民共和国民法典》相关规定，判决如下：被告" + defendant + "于本判决生效之日起十日内偿还。"
                + "案件受理费由被告负担。审判长" + randomName(r, i + 2) + "。" + court + "人民法院。";
        return new Document(title, caseNo(r, 2019 + r.nextInt(5)),
                List.of(plaintiff, defendant), cause, body, null);
    }

    public static List<Document> corpus(int n, long seed) {
        Random r = new Random(seed);
        List<Document> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) out.add(randomDoc(r, i));
        return out;
    }

    public static MemoryStore memory() {
        return new MemoryStore();
    }

    public static SqliteStore sqlite(Path dir) {
        return new SqliteStore(dir.resolve("cloud.db"));
    }

    /** 一位律师的完整身份：密钥 + 已打开的库。 */
    public record Actor(MemberKeys keys, Vault vault) {}

    public static Actor admin(MemoryStore store) {
        Vault v = Vault.create(store, "首席合伙人", false, 1_000_000);
        return new Actor(v.keys(), v);
    }

    public static Actor join(Vault adminVault, String name, String permSpec, MemoryStore store) {
        MemberKeys keys = MemberKeys.generate();
        adminVault.addMember(name, com.legalvault.model.Perm.of(permSpec), keys);
        return new Actor(keys, Vault.open(store, keys, false, 1_000_000));
    }
}
