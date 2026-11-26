package com.legalvault.chinese;

import java.util.HashSet;
import java.util.Set;

/** 常见姓氏表（单姓 + 复姓），用于识别"像姓名"的词，从而只为姓名生成拼音键。 */
public final class Surnames {
    private Surnames() {}

    private static final String SINGLE_STR =
            "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤常温康施文牛樊葛邢安齐易乔伍庞颜倪庄聂章鲁岳翟殷詹申欧耿关兰焦俞左柳甘祝包宁尚符舒阮柯纪梅童凌毕单季裴霍涂成苗谷盛曲翁冉骆蓝路游辛靳管柴蒙鲍华喻祁蒲房滕屈饶解牟艾尤阳时穆农司卓古吉缪简车项连芦麦褚娄窦戚岑景党宫费卜冷晏席卫米柏宗瞿桂全佟应臧闵苟邬边卞姬师和仇栾隋商刁沙荣巫寇桑郎甄丛仲虞敖巩明佘池查麻苑迟邝官封谈匡鞠惠荆乐冀郁胥南班储原栗燕楚鄢劳谌奚皮粟冼蔺楼闻厉伊仝郜阚权帅屠朴盖练廉禹祖漆巴丰支卿国狄平计索宣晋相初门云容敬来扈晁芮都普阙浦戈伏鹿薄邸雍辜羊乌母裘修邰赫杭况宿鲜印逯隆茹诸战慕危亢嵇湛宾戎勾茅利於居揭干但尉治斯元束檀衣信展阴昝智幸奉植衡富尧闭由";

    private static final String COMPOUND_STR =
            "欧阳|太史|端木|上官|司马|东方|独孤|南宫|万俟|闻人|夏侯|诸葛|尉迟|公羊|赫连|" +
            "澹台|皇甫|宗政|濮阳|公冶|太叔|申屠|公孙|慕容|仲孙|钟离|长孙|宇文|司徒|鲜于|" +
            "司空|闾丘|子车|亓官|司寇|巫马|公西|颛孙|壤驷|公良|漆雕|乐正|宰父|谷梁|拓跋|" +
            "夹谷|轩辕|令狐|段干|百里|呼延|东郭|南门|羊舌|微生|梁丘|左丘|东门|西门|第五";

    public static final Set<String> SINGLE = splitChars(SINGLE_STR);
    public static final Set<String> COMPOUND = splitCompounds(COMPOUND_STR);

    /**
     * 以姓氏字开头、但显然不是姓名的高频词（诉讼角色、常用词）。
     * 这些词不生成拼音键，避免"原告→yuangao"这类噪声键。
     */
    public static final Set<String> NOT_NAMES = Set.of(
            "原告", "被告", "本院", "本案", "依法", "公开", "开庭", "审理", "判决", "裁定",
            "上诉", "申诉", "申请", "执行", "证据", "质证", "鉴定", "勘验", "送达", "调解",
            "和解", "撤诉", "管辖", "保全", "查封", "扣押", "冻结", "拍卖", "变卖", "清偿",
            "偿还", "赔偿", "支付", "承担", "负担", "享有", "履行", "违约", "解除", "撤销",
            "确认", "驳回", "支持", "采纳", "查明", "认为", "鉴于", "依照", "根据", "适用",
            "法院", "法官", "律师", "当事", "代理", "辩护", "公诉", "检察", "公安", "机关",
            "合同", "协议", "借款", "贷款", "利息", "本金", "保证", "抵押", "质押", "担保",
            "婚姻", "家庭", "继承", "遗嘱", "抚养", "赡养", "扶养", "监护", "收养", "离婚");

    private static Set<String> splitChars(String s) {
        Set<String> out = new HashSet<>(s.length() * 2);
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            int n = Character.charCount(cp);
            out.add(s.substring(i, i + n));
            i += n;
        }
        return out;
    }

    private static Set<String> splitCompounds(String s) {
        Set<String> out = new HashSet<>();
        for (String t : s.split("\\|")) if (!t.isEmpty()) out.add(t);
        return out;
    }

    /** 是否以常见姓氏开头（单姓或复姓）。 */
    public static boolean startsWithSurname(String s) {
        if (s == null || s.isEmpty()) return false;
        if (s.length() >= 2 && COMPOUND.contains(s.substring(0, 2))) return true;
        return SINGLE.contains(s.substring(0, 1));
    }

    /** 是否"像姓名"：2-4 个汉字、以常见姓氏开头，且不是法律高频词。 */
    public static boolean isNameLike(String s) {
        if (s == null || s.length() < 2 || s.length() > 4) return false;
        if (!Pinyin.isAllHan(s)) return false;
        if (NOT_NAMES.contains(s)) return false;
        return startsWithSurname(s);
    }

    /** 是否为法律高频非姓名词。 */
    public static boolean isLegalStopword(String s) {
        return NOT_NAMES.contains(s);
    }
}
