# 律所案卷「前向隐私 / 后向隐私」动态可搜索加密（Java）

一套面向中国法律文书场景的动态可搜索加密（Dynamic Searchable Symmetric Encryption, DSSE）
参考实现：文档加密后存放在不可信的公有云上，服务器只持有随机化的索引标签与密文；
客户端（律师）可以按 **当事人姓名** 与 **案由关键词** 检索，并支持 **新增 / 修改 / 删除** 文档。

设计同时满足：

- **前向隐私（forward privacy）**：新增文档时，即使服务器此前已经处理过对该关键词的检索，
  也无法判断新文档是否包含该关键词，更无法算出它的索引标签。
- **后向隐私（backward privacy）**：文档被删除或修改后，再次检索不再返回它的旧内容。
- **结果隐藏（result-hiding）**：检索时服务器只返回加密的文档标识，明文文档标识只出现在客户端。
- **多律师共享检索权限**：每位律师用自己的 X25519 私钥解封被包裹的律所主密钥。
- **客户端状态极小**：只保存 `32 字节主密钥` + `每个索引词的链式计数器` + `一个 64 位逻辑时钟`，
  与文档数量无关；正文、标题、当事人、索引词都只存在于服务器上的密文文档块里。
- **中文处理**：分词（词典 + HMM）、繁简归一、去声调拼音同音归并。

> 这是可运行、有完整测试的参考实现，不是可直接上生产的密码学产品。见文末「安全边界」。

## 目录

- [快速开始](#快速开始)
- [威胁模型与承诺](#威胁模型与承诺)
- [为什么是这套构造](#为什么是这套构造)
- [协议细节](#协议细节)
- [中文检索](#中文检索)
- [多律师与密钥管理](#多律师与密钥管理)
- [测试与实测数据](#测试与实测数据)
- [代码结构](#代码结构)
- [安全边界与已知限制](#安全边界与已知限制)
- [参考文献](#参考文献)

## 快速开始

需要 JDK 21 与 Gradle。本机 JDK 不在 PATH 上时：

```bash
export JAVA_HOME=/Users/shizhihui/jdk-local/jdk-21.0.13+9/Contents/Home
export PATH=$JAVA_HOME/bin:$PATH

gradle test                 # 全部测试（含 20 万文档规模测试，约 1 分钟）
gradle run                  # 运行交互式演示（org.lawfirm.dsse.Demo）
java -jar build/libs/lawfirm-dsse-1.0.0.jar   # 或直接运行打好的 jar
```

演示输出（节选）：

```
-- 2. 检索：'张伟'（文档为繁体「張偉」也应命中）
   '张伟' -> 2 份: [CASE-001, CASE-003]
-- 3. 检索：'章薇'（同音字，zhāng wēi）
   '章薇' -> 2 份: [CASE-001, CASE-003]
-- 5. 修改 CASE-001 的当事人为孙丽
   修改后检索 '张伟': [CASE-003]
   修改后检索 '孙丽': [CASE-001]
-- 7. 前向隐私检查：检索令牌可推导 4 个标签；检索后新增条目标签是否在其中: 否（前向隐私成立）
```

最小用法：

```java
FirmKeys keys = FirmKeys.generate();            // 律所主密钥
Server server = new Server(keys);               // 不可信云
ClientState state = new ClientState();          // 由律所共享、加密保存
var engine = new SearchableEngine(keys, server, state, TermExtractor.createDefault());

engine.index(new CaseDocument("CASE-001", "民间借贷纠纷", "原告张伟诉被告李娜……", Set.of("张伟", "李娜")));
List<CaseDocument> hits = engine.search("张伟", 20);
engine.modify(new CaseDocument("CASE-001", "民间借贷纠纷", "原告孙丽诉被告李娜……", Set.of("孙丽", "李娜")));
engine.delete("CASE-001");
```

## 威胁模型与承诺

服务器是 **诚实但好奇（honest-but-curious）** 的：它会正确执行协议，但会记录并分析它看到的一切。
它可能长期保存历史交互，并跨检索、跨更新做关联分析。

服务器**能看到**的（即可泄漏的 transcript）：

| 项目 | 说明 |
| --- | --- |
| 每次更新的标签与密文条目 | 固定 32 字节标签 + 45 字节密文，看起来是随机串 |
| 每次检索的令牌 | 只需 1 个固定大小令牌（`locKey` + `count` + 覆盖的 GGM 子树），与 `log n` 同阶 |
| 每次检索返回的条目数量 | 决定了该关键词当时的匹配文档数 |
| 文档密文的长度 | 与明文长度相关（可按需填充隐藏） |

服务器**看不到**的：

- 任何索引词、当事人姓名、案由、文档标识（明文或直接编码）。
- 新增条目属于哪个关键词、哪份文档；它是否与以前检索过的关键词相关。
- 被删除或修改条目的内容（只能看到又追加了若干随机条目）。

**前向隐私**的精确含义：对关键词 `w` 的一次检索给出覆盖 `[0, c)` 的受限密钥后，服务器无法
计算第 `c` 个（及以后）叶子的值；而检索会令该关键词冻结、后续更新进入**新的一代**（新的根），
所以检索之后的新增条目对服务器完全不可预测。

**后向隐私**的精确含义（本文实现接近 Fides/Σoφoς 的 *Type-II* 级别）：删除/修改不暴露被删条目的
内容；检索时客户端按版本号坍缩，旧版本被淘汰。注意：由于本构造不含 ORAM，**一次检索会暴露该关键词
历史上写入过的条目数量**（即 update pattern），这与 Fides 的泄漏一致。

## 为什么是这套构造

需求里几条互相拉扯：既要前向隐私、又要删除后旧结果不可见、还要增量更新且客户端状态极小。
逐一对应到文献中的构造：

1. **索引链 = Diana**（Bost–Minaud–Ohrimenko, CCS'17 §5.2）。
   每个关键词用一棵 GGM 伪随机树按计数器产生“叶子 → 标签”。更新时客户端用第 `i` 个叶子；
   检索时只把覆盖 `[0, c)` 的**受限密钥**交给服务器。受限密钥无法求值第 `c` 个叶子，
   因此服务器推不出下一次更新——这正是前向隐私的来源，且只需对称原语（比 RSA 型 Σoφoς 快得多）。
2. **检索后前向隐私 = LSM 式“代”**。
   Diana 的链是只追加的；若检索后继续在同一棵树上追加，服务器已持有覆盖 `[0,c)` 的密钥，
   再给一个叶子就能推出第 `c` 个。所以在检索时**冻结**该关键词，后续更新写入 `e+1` 代（全新根）。
   这样“检索 → 新增”对服务器不可预测（见 `SecurityPropertyTest` / `LeakageAuditTest`）。
   当代数积累后，客户端可**压缩（compact）** 已冻结的代，使索引和检索开销保持有界。
3. **删除/修改 = Fides 的 B′(Σ)** （Diana 论文 Alg. 2）。
   索引条目是带版本号的 `ADD`/`DEL` 墓碑；客户端对每份文档保留版本号最大的那条，
   删除即“版本更大的 DEL”，修改即“旧词 DEL + 新词 ADD”。服务器只见到密文条目。
   用 64 位全局逻辑时钟（放在共享 `ClientState`）而非“每文档版本号”，
   保证 **删除后重新索引的文档一定比删除更新**，不会被旧墓碑遮蔽。
4. **结果隐藏**：条目的明文是 `docUid(8) ‖ version(8) ‖ op(1)`，用**每条目独立密钥**加密；
   该密钥只由主密钥派生、从不下发。所以服务器即使解出标签也算不出条目内容。
5. **中文**：见[中文检索](#中文检索)。
6. **多律师**：X25519 + HKDF + AES-GCM 把主密钥逐个包裹给成员公钥；无需共享口令、无需重加密。

为什么不直接用“关键词哈希 + 计数”的方案（现状）：那种方案对同一关键词每次检索都用同一个哈希，
服务器统计查询/命中频次即可做频次分析；且新增文档的令牌可预测、删除后旧条目仍可被检索到。
本实现里每次更新标签都由新的伪随机叶子产生，检索令牌是受限密钥而非固定哈希。

## 协议细节

### 密钥派生（`FirmKeys`，全部 HMAC-SHA256，域分离）

| 派生 | 用途 |
| --- | --- |
| `root(T,e)` | 关键词 `T`、第 `e` 代的 GGM 树根 |
| `locKey(T,e)` | 把 GGM 叶子映射为标签 `UT` 的密钥（检索时下发给服务器，无叶子则无用） |
| `valKey(T,e,i)` | 第 `(T,e,i)` 条目的 AEAD 密钥（**永不下发**） |
| `docUid(docId)` | 文档的 64 位伪名（稳定、不含明文） |
| `docKey` | 文档密文块的密钥 |

### 一次更新（`UpdateProtocol`）

对 `(T, e, i)`：

```
leaf  = GGM.leaf(root(T,e), i)          // 32B
label = HMAC(locKey(T,e), "ut" ‖ leaf)  // 32B，服务器索引的键
entry = AES-256-GCM(valKey(T,e,i)).encrypt(Payload(docUid, version, op),
                                           aad = "dsse-entry-v1" ‖ T ‖ e ‖ i)   // 45B
```

服务器对更新只做 `index[label] = entry`。

### 一次检索（`SearchProtocol`）

1. 客户端对关键词的每一代构造令牌 `(locKey, count, cover)`，`cover` 是覆盖 `[0,count)` 的
   GGM 子树集合（大小 ≤ `DEPTH`，实际远小）。
2. 服务器对 `cover` 里每个子树展开叶子，`label = HMAC(locKey,"ut",leaf)`，取出条目返回。
3. 客户端按同样的叶子顺序用 `valKey` 解密条目，按 `docUid` 保留 `version` 最大者，
   只输出 `op = ADD` 的文档；最后把该关键词 `freeze()` 到下一代。
4. 对多词查询，每个词展开为一组可互换索引词（词本身 / 拼音 / 字二元组），
   **词内 OR、词间 AND**。

### 修改 / 删除（`SearchableEngine`）

- **修改**：取旧密文块得到旧索引词集合；对消失的词写 `DEL`、新增的词写 `ADD`，全部用新时钟值；
  重写密文块。
- **删除**：对每个旧词写 `DEL`，删除密文块。
- 所有令牌先全部构造、再统一提交，构造阶段失败则索引与状态都不动（原子性）。

### 客户端状态（`ClientState` + `TermState`）

```
clock: 64bit
per term T:  currentEpoch, currentCount, {finishedEpoch -> count}
```

与文档数无关。20 万文档实测仅 **19 KB**。`finishedCounts` 用于压缩时重建已冻结代的 cover，
压缩后清空，因此始终保持很小。

## 中文检索

目标：同一个名字/案由，无论简繁、全半角、常见同音写法，都能命中。

- **归一化**（`ChineseNormalizer`）：NFKC → 繁转简（OpenCC 短语表优先、字符表兜底）→ 小写、
  非汉字母数字转空格。
- **分词**（`Segmenter`）：jieba 词典 + 动态规划（按 `log p(w)` 最大），
  连续单字串再用 jieba 的 **B/M/E/S HMM** 重新切分，使未登录人名（如 `张伟`、`王小明`）
  成为一个词而不是逐字。
- **拼音**（`PinyinTable`）：去声调拼音；内置常见多音姓氏覆盖（单 shàn、曾 zēng、解 xiè、仇 qiú …）。
- **索引词**（`TermExtractor.documentTerms`）：每个词 `w:zw:<词>` 与 `w:py:<拼音>`；
  每个相邻汉字对 `g:zw:<ab>` 与 `g:py:<拼音>`。二元组让 OOV 姓名在文档/查询切分不一致时仍能命中，
  也让“姓+名”能匹配出现在更长词里的姓名。
- **查询**（`TermExtractor.queryGroups`）：每个查询词一组可互换索引词（词、拼音、字二元组），
  组内 OR、组间 AND。

因此 `張偉` 的文档能被 `张伟` / `章薇`（同音）命中，`李娜 离婚` 要求两者同时出现。

语言资源由 `tools/gen_zh_resources.py` 从 OpenCC / pinyin-data / jieba 编译为
`src/main/resources/zh/*.gz`（共约 680 KB，已随仓库提供）。

## 多律师与密钥管理

```java
Firm firm = new Firm(FirmKeys.generate());
KeyPair alice = firm.enroll("alice");     // 律所保存 alice 的公钥与被包裹的主密钥
KeyPair bob   = firm.enroll("bob");

FirmKeys aliceKeys = Firm.unlock(firm.member("alice"), alice.getPrivate()); // 律师本地解封
```

- 主密钥以 **X25519 ECDH → HKDF-SHA256 → AES-256-GCM** 包裹给每位成员公钥；
  包裹绑定双方公钥作 AAD，不能张冠李戴。
- 所有成员共享**同一个** `ClientState`（它记录每个关键词的链位置），因此生产环境需要
  “读-改-写”加锁或事务；这是唯一需要同步的共享状态。
- `Firm.rotate(keep)` 轮换主密钥并重新包裹给留存成员：被移除成员此后无法解密新数据
  （已解封的旧主密钥无法追回，真正吊销需要对存量数据按新主密钥重建索引）。

## 测试与实测数据

51 个测试，覆盖：加密原语（含 RFC 5869 HKDF 向量）、中文归一/分词/同音、端到端增删改查、
前向隐私、后向隐私、结果隐藏、多律师、持久化、压缩、规模。

规模实测（`ScaleTest`，20 万文档，JDK 21，单机）：

```
indexed 200,000 docs in 97.1s; terms=538 entries=8,790,740; clientState=19,388 bytes;
search '周敏' -> 3998 docs in 0.111s
```

即：约 2,000 文档/秒增量索引；客户端状态 19 KB；单关键词检索 0.1 秒。

## 代码结构

```
src/main/java/org/lawfirm/dsse/
  crypto/    Hmac, Kdf, AesGcm, Ggm(受限 PRF), KeyWrap, Bytes, ByteKey
  zh/        ChineseNormalizer, Segmenter, Lexicon, PinyinTable, TermExtractor, Resources
  FirmKeys   主密钥与全部派生
  ClientState / TermState   客户端状态（每词链位置 + 逻辑时钟）
  UpdateProtocol / SearchProtocol   两端各自一半的协议
  EncryptedIndex / DocumentStore / Server   服务器侧（只有密文）
  SearchableEngine   客户端门面（index / modify / delete / search / compact）
  Firm / KeyWrap     多律师
  Demo               可运行演示
src/test/java/...     各测试
tools/gen_zh_resources.py   语言资源编译脚本
```

## 安全边界与已知限制

诚实说明这套实现**不是**什么：

1. **不是抗恶意服务器**。没有可验证性（verifiability）：恶意服务器可以返回错误/不完整的条目。
   当前实现会对“条目数不符”“GCM 校验失败”等抛错（不会静默返回部分结果），但完整的
   可验证 SSE（如带集合哈希校验）未实现。
2. **泄漏了检索模式与更新模式**。重复检索同一关键词服务器可以看出“又查了同一个词”；
   一次检索会暴露该词历史条目数（Type-II 后向隐私的固有泄漏）。要隐藏这些需要 ORAM/oblivious
   结构，代价是数量级的性能下降，不在本实现范围。
3. **文档长度与写入时刻**对服务器可见（密文长度、更新事件时间）。
4. **检索令牌大小**为 `O(log n)` 个 GGM 子树而非 O(1)（Diana 的已知特性；用 RSA 的 Σoφoς 能做到 O(1)，
   但每次检索要做多次大数运算，本实现选择对称原语）。
5. **共享 `ClientState` 需要并发控制**；多律师同时写同一关键词时必须串行化，否则计数器会冲突。
6. **语言模型是编译期资源**，不是在线学习；jieba/OpenCC 的覆盖决定分词与繁简质量。
7. **口令与私钥的保护**（律师本地私钥的存储、主密钥包裹文件的保管）属于部署问题，代码只提供原语。

## 参考文献

- R. Bost, B. Minaud, O. Ohrimenko. *Forward and Backward Private Searchable Encryption from
  Constrained Cryptographic Primitives.* ACM CCS 2017. (Diana / Fides / B′(Σ))
- R. Bost. *Σοφος: Forward Secure Searchable Encryption.* ACM CCS 2016. (TDP 前向隐私链)
- O. Goldreich, S. Goldwasser, S. Micali. *How to Construct Random Functions.* JACM 1986. (GGM)
- E. Kirda 等关于文件注入攻击的讨论见 Diana 论文引言；中文资源来自
  [OpenCC](https://github.com/BYVoid/OpenCC)、[pinyin-data](https://github.com/mozillazg/pinyin-data)、
  [jieba](https://github.com/fxsjy/jieba)（均为 Apache-2.0 / MIT 许可）。
