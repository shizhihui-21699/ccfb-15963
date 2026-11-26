# 架构与协议细节

本文是 `README.md` 的补充，面向要审查或二次开发的工程师。

## 1. 端到端数据流

```
                         客户端（律所内网 / 律师电脑）
 ┌─────────────────────────────────────────────────────────────────┐
 │  Document ──► 归一化 ──► 分词 ──► 变体   ──┐                       │
 │  (标题/当事人/案由/案号)                    │                       │
 │                                             ▼                       │
 │                            label = HMAC(BK_{e,i}, "L|"‖tw(v))      │
 │                            ct   = AES-GCM(压缩+填充(条目, 元数据, 正文))│
 └─────────────────────────────────────────────┬───────────────────┘
                                               │ 只上传 (label, ct)
                                               ▼
                         云端（公有云，不可信）
 ┌─────────────────────────────────────────────────────────────────┐
 │  batches(batch_id, epoch, epoch_index)     ← 每批次一行，不可变     │
 │  entries(label PK, batch_id, epoch, ct)    ← 纯追加                 │
 │  docs(doc_id PK, epoch, meta_ct, body_ct)                          │
 │  members(member_id, sign_pub, kx_pub, perms, revoked)              │
 │  envelopes(epoch, member_id, eph_pub, wrapped)  ← 群组密钥封装      │
 │  audit(seq, …, prev_hash, hash, sig)       ← 哈希链                │
 └─────────────────────────────────────────────────────────────────┘
```

检索时客户端拿 `batches()` 的公开批次清单，对每个批次的每个查询变体本地算 label，
`getEntries(labels)` 点查回来解密、做版本过滤与明文校验。**云端全程只见到随机标签。**

## 2. 密钥层级

```
MK (32B, 仅管理员)
 └─ GK_e = HKDF(MK, salt=uid, "lv/gk/v1|e")        每世代群组密钥，封送给每位律师
     ├─ IK_e  = HKDF(GK_e, "lv/ik/v1")             索引密钥
     │   └─ tw(v) = HMAC(IK_e, "tw|"‖v)            关键词令牌（仅客户端）
     ├─ BK_{e,i} = HKDF(GK_e, "lv/batch/v1|i")     每批次标签密钥
     │   └─ label = HMAC(BK_{e,i}, "L|"‖tw(v))     云端可见标签
     ├─ kEntry(label) = HKDF(GK_e, "lv/entry/v1"‖label)
     ├─ kDoc(docId)   = HKDF(GK_e, "lv/doc/v1"‖docId)
     └─ kMeta(docId)  = HKDF(GK_e, "lv/meta/v1"‖docId)
```

- 所有派生都有域分隔字符串，任何两条路径都不会落到同一密钥。
- 每个条目的 AES 密钥唯一（由 label 派生），因此随机 nonce 不存在重用风险；
  密文的 AAD 绑定 `(label, epoch)` 或 `(docId, epoch)`，云端无法把密文在位置间搬移。

## 3. 前向隐私的精确论证

设 A 时刻检索过关键词 v，云端记录下当时点查的标签集合 `S_A = {label(b, v) : b 已存在}`。
之后在批次 `b' > max(b)` 写入含 v 的新文档，标签 `label(b', v)=HMAC(BK_{e,b'}, "L|"‖tw(v))`。

- `BK_{e,b'}` 由 `GK_e` 经 HKDF 派生，**只在客户端**存在；
- 云端从未收到 `tw(v)`、`BK`、`GK_e`；
- 它与 `S_A` 中的任何元素都涉及**不同的 HMAC 密钥**，因此输出在计算上不可区分、无法关联。

所以云端无法回答"新批次里有没有你们搜过的关键词"。测试 `ForwardPrivacyTest` 逐个验证了
`newLabels ∩ labelsAtSearchTime == ∅`。

## 4. 版本化失效（删除/修改）

条目明文：`count || (docId, ver) * count`

检索判定（`Vault.finishSearch`）：
```
accept(doc) ⟺ ¬meta.deleted
            ∧ ∃(docId=doc.docId ∧ ver=meta.version)   // 版本必须等于当前版本
            ∧ ∀clause: clauseSatisfied(clause, variants)  // 每个子句都满足
            ∧ ∀clause: Verifier.matches(plaintext)
```
- 更新 → `meta.version+1`，旧条目 `ver` 不再相等 → 失效；
- 删除 → 删除 `docs` 行 → 取不到 meta → 失效；
- 即使云端重放旧条目、保留已删除文档，也过不了上述判定。

## 5. 压实（控制长期膨胀）

`Vault.compactIndex()`：枚举 `allDocIds()` → 解密各自 meta → 重建全部变体 → 写入新批次
→ `Store.compact()` 在**同一事务**里删除全部旧批次条目 → `VACUUM` 回收文件空间。

压实不削弱前向隐私：它只在客户端进行，不向云端暴露任何新令牌；旧批次本就只对应历史数据。

## 6. 并发表

- 同一世代的批次序号由云端 `epoch_index` 唯一索引 + CAS 保证；冲突时 `flush()` 重新取号重试。
- 多律师并发写入 → 各自独立批次，互不阻塞。
- 所有存储方法 `synchronized`（单连接），SQLite WAL 允许并发读。
- 版本号在 `DocMeta` 内，更新是"读当前版本 → 写新版本 → 新批次"，并发更新的后写者胜。

## 7. 与前作（Sophos / Diana 类）的关系

学术方案常把检索令牌交给服务器，服务器沿"结果链"遍历；那要求复杂的链式结构与每词状态。
本实现利用"客户端本来就有群组密钥"这一现实前提，让**客户端自己算全部标签**，
从而获得同等的前向隐私，同时：

- 服务器更"笨"：只做点查，不需要理解索引结构；
- 客户端状态做到最小（无每词状态）；
- 代价是检索需枚举全部批次（O(批次数 × 变体数) 次点查）——实测 12 万文档、13ms 可接受。
  批次数达到数千时，可加"按变体前缀分层批次"或客户端缓存来进一步削减。
