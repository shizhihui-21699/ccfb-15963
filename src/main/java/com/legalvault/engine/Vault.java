package com.legalvault.engine;

import com.legalvault.chinese.Keywords;
import com.legalvault.chinese.Verifier;
import com.legalvault.crypto.*;
import com.legalvault.model.*;
import com.legalvault.server.*;
import com.legalvault.server.ServerModel.*;
import com.legalvault.util.Pad;
import com.legalvault.util.Zip;

import java.util.*;

/**
 * 客户端引擎：加解密、标签派生、检索与明文校验都在这里完成；云服务端只见密文与伪随机标签。
 *
 * <h2>前向隐私</h2>
 * 每次刷盘都写入一个<b>新批次</b>。批次标签密钥
 * {@code BK_{e,i} = HKDF(GK_e, "batch"|i)} 只由客户端派生，标签
 * {@code label = HMAC(BK_{e,i}, tw(variant))}。<b>服务器从未收到 tw 或 BK</b>，
 * 且 BK 随批次变化，因此：
 * <ul>
 *   <li>同一关键词在不同批次产生完全不同的标签 ⇒ 无法跨批次统计频率；</li>
 *   <li>新写入的标签与任何历史检索所暴露的标签集合零交集 ⇒ 无法判断新文档是否含旧检索词。</li>
 * </ul>
 *
 * <h2>删除 / 修改的失效</h2>
 * 条目内嵌 {@code (docId, 文档版本)}。检索时只接受"条目版本 == 当前元数据版本"的记录；
 * 删除会物理移除文档行，旧条目因找不到元数据而被丢弃。即使云端恶意保留旧条目，旧结果也不会返回。
 */
public final class Vault {
    public static final int DEFAULT_FLUSH_DOCS = 512;
    /**
     * 单个索引条目最多承载的文档数。取 204：{@code 4 + 204*20 = 4084}，
     * 恰好落入 4096 桶（几乎零浪费），同时限制单条目密文体积。
     */
    public static final int MAX_DOCS_PER_ENTRY = 204;
    /** 服务端批量查询的单批上限。 */
    private static final int FETCH_CHUNK = 512;

    private final Store store;
    private final KeyRing ring;
    private final MemberKeys keys;
    private final Keywords keywords;
    private final boolean indexBody;
    private final int flushDocs;
    /** 单批次某变体的最大分片数上界：搜索逐层探测到此上限即止。由 flushDocs 推导，保证不变量。 */
    private final int maxChunks;
    /** 本成员被授予的权限位（来自云端成员注册表），用于引擎内的纵深防御检查。 */
    private final Perm perm;

    /** variant → 该变体在本批次中命中的文档；值按 MAX_DOCS_PER_ENTRY 切片。 */
    private final Map<String, List<List<DocVer>>> pending = new LinkedHashMap<>();
    private final List<DocRow> pendingDocs = new ArrayList<>();
    private int pendingDocCount = 0;

    private record DocVer(byte[] docId, int version) {}

    private Vault(Store store, KeyRing ring, MemberKeys keys, Keywords keywords,
                  boolean indexBody, int flushDocs, Perm perm) {
        this.store = store;
        this.ring = ring;
        this.keys = keys;
        this.keywords = keywords;
        this.indexBody = indexBody;
        this.flushDocs = flushDocs;
        this.perm = perm;
        // 单批次至多 flushDocs 篇文档，故某变体最多 ceil(flushDocs / 204) 片；
        // 加上 1 片余量，搜索不会因分片上限而漏掉合法数据。
        this.maxChunks = (flushDocs + MAX_DOCS_PER_ENTRY - 1) / MAX_DOCS_PER_ENTRY + 1;
    }

    // ================================================================ 创建 / 打开

    public static Vault create(Store store, String adminName, boolean indexBody) {
        return create(store, adminName, indexBody, DEFAULT_FLUSH_DOCS);
    }

    public static Vault create(Store store, String adminName, boolean indexBody, int flushDocs) {
        if (store.vault() != null) throw new IllegalStateException("云端库已存在");
        byte[] uid = Bytes.random(32);
        byte[] mk = Bytes.random(32);
        MemberKeys keys = MemberKeys.generate();
        store.putVault(new VaultRow(uid, 0, System.currentTimeMillis()));
        store.putMember(new MemberRow(keys.memberId(), keys.signPubEnc(), keys.kxPubEnc(),
                adminName, Perm.ALL.bits(), System.currentTimeMillis(), false));
        byte[] gk = KeyDerivation.groupKey(mk, uid, 0);
        store.putEnvelopes(List.of(wrapFor(keys.kxPublic(), gk, 0, keys.memberId())));
        KeyRing ring = new KeyRing(uid);
        ring.setMasterKey(mk);
        ring.putEpoch(0, gk);
        return new Vault(store, ring, keys, new Keywords(), indexBody, flushDocs, Perm.ALL);
    }

    public static Vault open(Store store, MemberKeys keys, boolean indexBody) {
        return open(store, keys, indexBody, DEFAULT_FLUSH_DOCS);
    }

    public static Vault open(Store store, MemberKeys keys, boolean indexBody, int flushDocs) {
        VaultRow v = store.vault();
        if (v == null) throw new IllegalStateException("云端库不存在");
        MemberRow me = store.getMember(keys.memberId());
        if (me == null) throw new AccessDeniedException("当前密钥不属于该库的任何成员");
        if (me.revoked()) throw new AccessDeniedException("该成员已被吊销");
        KeyRing ring = new KeyRing(v.uid());
        for (EnvelopeRow e : store.envelopesFor(keys.memberId())) {
            try {
                ring.putEpoch(e.epoch(), KeyWrap.unwrap(keys.kxPrivate(),
                        new KeyWrap.Envelope(e.ephemeralPub(), e.wrapped()),
                        Aad.envelope(e.epoch(), keys.memberId())));
            } catch (CryptoException ignore) {
                // 非本成员或被损坏
            }
        }
        return new Vault(store, ring, keys, new Keywords(), indexBody, flushDocs, Perm.fromBits(me.perms()));
    }

    // ================================================================ 权限

    /** 本成员的权限位。 */
    public Perm perm() {
        return perm;
    }

    private void require(Perm need, String what) {
        if (!( (!need.search() || perm.search())
                && (!need.ingest() || perm.ingest())
                && (!need.delete() || perm.delete())
                && (!need.admin() || perm.admin()) )) {
            throw new AccessDeniedException("权限不足：执行「" + what + "」需要 " + need + "，当前为 " + perm);
        }
    }

    // ================================================================ 入档 / 更新 / 删除

    public byte[] add(Document doc) {
        require(Perm.LAWYER, "入档");
        requireEpochKey();
        byte[] docId = KeyDerivation.newDocId(Bytes.random(16));
        writeDoc(docId, doc, 1, 0);
        return docId;
    }

    public void update(byte[] docId, Document doc) {
        require(new Perm(true, true, false, false), "更新");
        requireEpochKey();
        DocMeta cur = loadMeta(docId);
        if (cur == null || cur.deleted) throw new IllegalArgumentException("文档不存在或已删除");
        writeDoc(docId, doc, cur.version + 1, cur.createdAt);
    }

    public void delete(byte[] docId) {
        require(new Perm(false, false, true, false), "删除");
        requireEpochKey();
        if (loadMeta(docId) == null) return;
        store.apply(new Mutation(List.of(), List.of(docId)));
    }

    private void writeDoc(byte[] docId, Document doc, int version, long createdAt) {
        int epoch = currentEpoch();
        long now = System.currentTimeMillis();
        DocMeta meta = new DocMeta();
        meta.docId = docId;
        meta.title = doc.title();
        meta.caseNo = doc.caseNo();
        meta.parties = new ArrayList<>(doc.parties());
        meta.cause = doc.cause();
        meta.version = version;
        meta.createdAt = createdAt == 0 ? now : createdAt;
        meta.updatedAt = now;
        meta.author = keys.memberId();

        Set<String> variants = QueryPlan.documentVariants(doc.title(), doc.caseNo(), doc.parties(),
                doc.cause(), doc.body(), indexBody, keywords);
        DocVer dv = new DocVer(docId, version);
        for (String v : variants) {
            List<List<DocVer>> chunks = pending.computeIfAbsent(v, k -> new ArrayList<>());
            if (chunks.isEmpty() || chunks.get(chunks.size() - 1).size() >= MAX_DOCS_PER_ENTRY) {
                chunks.add(new ArrayList<>());
            }
            chunks.get(chunks.size() - 1).add(dv);
        }
        pendingDocs.add(new DocRow(docId, epoch, sealMeta(docId, meta, epoch),
                sealBody(docId, doc.body(), epoch), now));
        pendingDocCount++;
        if (pendingDocCount >= flushDocs) flush();
    }

    /** 把累积内容写入一个新批次。 */
    public synchronized long flush() {
        if (pendingDocCount == 0) return -1;
        int epoch = currentEpoch();
        byte[] gk = ring.groupKey(epoch);
        byte[] ik = KeyDerivation.indexKey(gk);

        while (true) {
            int idx = store.nextEpochIndex(epoch);
            try {
                // 每个 (变体, 分片) 生成一个独立标签：以 "variant#chunk" 作为令牌输入
                List<LabelValue> entries = new ArrayList<>();
                byte[] bk = KeyDerivation.batchKey(gk, idx);
                for (Map.Entry<String, List<List<DocVer>>> e : pending.entrySet()) {
                    List<List<DocVer>> chunks = e.getValue();
                    for (int c = 0; c < chunks.size(); c++) {
                        // 始终使用 "#c" 尾缀，保证索引与检索两端的键命名完全一致
                        String tokenInput = e.getKey() + "#" + c;
                        byte[] label = KeyDerivation.label(bk, tokenInput, ik);
                        EntryPayload p = new EntryPayload();
                        for (DocVer dv : chunks.get(c)) p.add(dv.docId(), dv.version());
                        entries.add(new LabelValue(label,
                                Pad.seal(KeyDerivation.entryKey(gk, label), p.encode(),
                                        Aad.entry(label, epoch), EntryPayload.BUCKET_SIZES)));
                    }
                }
                store.flush(new FlushRequest(epoch, idx, entries, new ArrayList<>(pendingDocs)));
                pending.clear();
                pendingDocs.clear();
                pendingDocCount = 0;
                return idx;
            } catch (ConflictException race) {
                // 其他律师同时刷盘，重取本世代下一个序号后重试
            }
        }
    }

    // ================================================================ 检索

    /**
     * 检索：子句之间"与"；子句内部要求全部必备变体命中，或任一拼音/整串变体命中。
     * 服务端只见到伪随机标签；最终由客户端在明文上精确校验。
     */
    public List<SearchHit> search(String query) {
        require(new Perm(true, false, false, false), "检索");
        List<Keywords.Clause> clauses = QueryPlan.parse(query, keywords);
        if (clauses.isEmpty()) return List.of();
        flush();

        Map<Integer, byte[]> ikCache = new HashMap<>();
        List<BatchRow> batches = store.batches();

        // 每个 (批次, 子句, 变体) 是一个待探测的"探测点"，分片从 0 递增。
        record Probe(int clause, String variant, int epoch, int epochIndex) {}
        List<Probe> frontier = new ArrayList<>();
        for (BatchRow b : batches) {
            if (!ring.has(b.epoch())) continue;
            byte[] gk = ring.groupKey(b.epoch());
            byte[] ik = ikCache.computeIfAbsent(b.epoch(), k -> KeyDerivation.indexKey(gk));
            for (int ci = 0; ci < clauses.size(); ci++) {
                for (String v : clauses.get(ci).allVariants()) {
                    frontier.add(new Probe(ci, v, b.epoch(), b.epochIndex()));
                }
            }
        }
        if (frontier.isEmpty()) return List.of();

        Map<ByteArrayKey, Set<Integer>> docClauses = new HashMap<>();
        Map<ByteArrayKey, Set<Integer>> docVersions = new HashMap<>();
        // 记录每个文档命中的具体变体，供子句级"与/或"判定
        Map<ByteArrayKey, Set<String>> docVariants = new HashMap<>();

        // 逐层探测：第 c 轮只对"上一轮取满"的探测点查 #c，直到没有取满的分片。
        // 上限由 flushDocs 推导，保证覆盖单批次所有合法分片。
        for (int chunk = 0; !frontier.isEmpty() && chunk < maxChunks; chunk++) {
            Map<ByteArrayKey, Probe> labelToProbe = new LinkedHashMap<>();
            for (Probe p : frontier) {
                byte[] gk = ring.groupKey(p.epoch());
                byte[] ik = ikCache.get(p.epoch());
                byte[] bk = KeyDerivation.batchKey(gk, p.epochIndex());
                byte[] label = KeyDerivation.label(bk, p.variant() + "#" + chunk, ik);
                labelToProbe.put(new ByteArrayKey(label), p);
            }
            List<byte[]> labelList = new ArrayList<>();
            for (ByteArrayKey k : labelToProbe.keySet()) labelList.add(k.bytes());

            Map<ByteArrayKey, EntryRow> got = fetchByLabels(labelList);
            List<Probe> next = new ArrayList<>();
            for (Map.Entry<ByteArrayKey, Probe> e : labelToProbe.entrySet()) {
                EntryRow row = got.get(e.getKey());
                if (row == null) continue; // 该分片不存在 ⇒ 该探测点结束
                Probe p = e.getValue();
                byte[] gk = ring.groupKey(p.epoch());
                EntryPayload payload;
                try {
                    payload = EntryPayload.decode(Pad.open(KeyDerivation.entryKey(gk, row.label()),
                            row.ciphertext(), Aad.entry(row.label(), p.epoch())));
                } catch (CryptoException ex) {
                    continue;
                }
                for (int i = 0; i < payload.size(); i++) {
                    ByteArrayKey dk = new ByteArrayKey(payload.docIds.get(i));
                    docClauses.computeIfAbsent(dk, x -> new HashSet<>()).add(p.clause());
                    docVersions.computeIfAbsent(dk, x -> new HashSet<>()).add(payload.versions.get(i));
                    docVariants.computeIfAbsent(dk, x -> new HashSet<>()).add(p.variant());
                }
                // 只有"恰好装满"的分片才可能还有后继分片
                if (payload.size() >= MAX_DOCS_PER_ENTRY) next.add(p);
            }
            frontier = next;
        }
        if (docClauses.isEmpty()) return List.of();
        return finishSearch(clauses, docClauses, docVersions, docVariants);
    }

    /** 按标签批量取条目（分块，避免单条 SQL 过长）；返回以标签为键的命中的行。 */
    private Map<ByteArrayKey, EntryRow> fetchByLabels(List<byte[]> labels) {
        Map<ByteArrayKey, EntryRow> out = new HashMap<>();
        for (int from = 0; from < labels.size(); from += FETCH_CHUNK) {
            List<byte[]> part = labels.subList(from, Math.min(from + FETCH_CHUNK, labels.size()));
            List<EntryRow> rows = store.getEntries(part);
            for (int i = 0; i < rows.size(); i++) {
                EntryRow r = rows.get(i);
                if (r != null) out.put(new ByteArrayKey(part.get(i)), r);
            }
        }
        return out;
    }

    /** 版本过滤 + 子句级"与/或"判定 + 明文校验，产出最终命中。 */
    private List<SearchHit> finishSearch(List<Keywords.Clause> clauses,
                                         Map<ByteArrayKey, Set<Integer>> docClauses,
                                         Map<ByteArrayKey, Set<Integer>> docVersions,
                                         Map<ByteArrayKey, Set<String>> docVariants) {
        List<byte[]> ids = new ArrayList<>();
        for (ByteArrayKey k : docClauses.keySet()) ids.add(k.bytes());
        List<SearchHit> hits = new ArrayList<>();
        for (DocRow row : store.getMetas(ids)) {
            if (row == null || !ring.has(row.epoch())) continue;
            DocMeta m;
            try {
                m = DocMeta.decode(openMeta(KeyDerivation.metaKey(ring.groupKey(row.epoch()), row.docId()),
                        row.meta(), Aad.meta(row.docId(), row.epoch())));
            } catch (CryptoException e) {
                continue;
            }
            if (m.deleted) continue;

            ByteArrayKey k = new ByteArrayKey(row.docId());
            Set<Integer> versions = docVersions.get(k);
            Set<String> variants = docVariants.get(k);
            if (versions == null || variants == null) continue;
            // 条目版本必须等于当前版本（旧条目因此失效）
            if (!versions.contains(m.version)) continue;
            // 每个子句都要被满足
            boolean ok = true;
            for (Keywords.Clause c : clauses) {
                if (!clauseSatisfied(c, variants)) { ok = false; break; }
            }
            if (!ok) continue;

            List<String> fields = QueryPlan.verifyFields(m.title, m.caseNo, m.parties, m.cause,
                    "", indexBody);
            for (Keywords.Clause c : clauses) {
                if (!Verifier.matches(c.normalized(), fields)) { ok = false; break; }
            }
            if (!ok) continue;
            hits.add(new SearchHit(m.docId, m.title, m.caseNo, m.parties, m.cause, m.version));
        }
        hits.sort(Comparator.comparing(SearchHit::title));
        return hits;
    }

    /**
     * 子句是否命中：{@code (全部必备二元组都出现) 或 (任一可替代键出现)}。
     * <p>可替代键专为"同音不同字"设计：查询「章叁」的二元组是 {@code b|章叁}，同音文书
     * 「张三」不含该二元组，只能靠拼音键 {@code p|zhangsan} 命中，因此两条判定必须是"或"。
     */
    private static boolean clauseSatisfied(Keywords.Clause c, Set<String> docVariants) {
        if (!c.required().isEmpty()) {
            boolean all = true;
            for (String v : c.required()) {
                if (!docVariants.contains(v)) { all = false; break; }
            }
            if (all) return true;
        }
        for (String v : c.alternative()) {
            if (docVariants.contains(v)) return true;
        }
        return false;
    }

    /** 单批次某变体的分片数上界（由 flushDocs 推导，见构造函数）。 */
    public int maxChunksPerVariant() {
        return maxChunks;
    }


    // ================================================================ 读取

    public String readBody(byte[] docId) {
        DocRow row = store.getDoc(docId);
        if (row == null) throw new IllegalArgumentException("文档不存在");
        return Bytes.str(Zip.inflate(Pad.open(KeyDerivation.docKey(ring.groupKey(row.epoch()), docId),
                row.body(), Aad.doc(docId, row.epoch())), 64 * 1024 * 1024));
    }

    public DocMeta readMeta(byte[] docId) {
        return loadMeta(docId);
    }

    // ================================================================ 成员与权限

    public void addMember(String name, Perm perm, MemberKeys member) {
        requireAdmin();
        byte[] mid = member.memberId();
        if (store.getMember(mid) != null) throw new IllegalArgumentException("成员已存在");
        store.putMember(new MemberRow(mid, member.signPubEnc(), member.kxPubEnc(), name,
                perm.bits(), System.currentTimeMillis(), false));
        List<EnvelopeRow> envs = new ArrayList<>();
        for (int e : ring.epochs()) envs.add(wrapFor(member.kxPublic(), ring.groupKey(e), e, mid));
        store.putEnvelopes(envs);
    }

    public int revokeMember(byte[] memberId) {
        requireAdmin();
        MemberRow m = store.getMember(memberId);
        if (m == null) throw new IllegalArgumentException("成员不存在");
        store.putMember(new MemberRow(m.memberId(), m.signPub(), m.kxPub(), m.displayName(),
                m.perms(), m.addedAt(), true));
        store.deleteEnvelopes(memberId);
        return rotateEpoch();
    }

    /** 轮换到新世代：新 GK 只封送给未吊销成员；被吊销者无法解密此后写入的数据。 */
    public int rotateEpoch() {
        requireAdmin();
        int next = currentEpoch() + 1;
        byte[] gk = KeyDerivation.groupKey(ring.masterKey(), ring.uid(), next);
        ring.putEpoch(next, gk);
        store.putVault(new VaultRow(ring.uid(), next, System.currentTimeMillis()));
        List<EnvelopeRow> envs = new ArrayList<>();
        for (MemberRow m : store.members()) {
            if (m.revoked()) continue;
            KeyWrap.Envelope env = KeyWrap.wrap(KeyWrap.decodePublic(m.kxPub()), gk,
                    Aad.envelope(next, m.memberId()));
            envs.add(new EnvelopeRow(next, m.memberId(), env.ephemeralPublic(), env.ciphertext()));
        }
        store.putEnvelopes(envs);
        return next;
    }

    // ================================================================ 索引压实

    /**
     * 索引压实：把当前全部有效文档重新索引到一个新批次，然后删除旧批次条目。
     * <p>解决的工程问题：删除/更新后，旧条目虽然已"逻辑失效"（版本/删除过滤），但仍占空间；
     * 长期增量更新会让索引持续膨胀。压实把这些失效条目物理清掉。
     * <p>证据是：作业只需枚举云端文档标识、解密元数据（均为客户端侧操作），
     * 不向云端透露任何检索令牌，也不改变前向隐私性质。
     *
     * @return 新批次号；无文档时返回 -1
     */
    public long compactIndex() {
        require(new Perm(false, false, true, false), "索引压实");
        requireEpochKey();
        flush();
        List<byte[]> docIds = store.allDocIds();
        if (docIds.isEmpty()) return -1;

        int epoch = currentEpoch();
        byte[] gk = ring.groupKey(epoch);
        byte[] ik = KeyDerivation.indexKey(gk);

        // 1) 解密所有文档的当前元数据，收集变体
        Map<String, List<List<DocVer>>> rebuilt = new LinkedHashMap<>();
        for (byte[] docId : docIds) {
            DocRow row = store.getDoc(docId);
            if (row == null) continue;
            DocMeta m;
            try {
                m = DocMeta.decode(openMeta(KeyDerivation.metaKey(ring.groupKey(row.epoch()), docId),
                        row.meta(), Aad.meta(docId, row.epoch())));
            } catch (CryptoException e) {
                continue;
            }
            if (m.deleted) continue;
            Set<String> variants = QueryPlan.documentVariants(m.title, m.caseNo, m.parties, m.cause,
                    "", indexBody, keywords);
            for (String v : variants) {
                List<List<DocVer>> chunks = rebuilt.computeIfAbsent(v, k -> new ArrayList<>());
                if (chunks.isEmpty() || chunks.get(chunks.size() - 1).size() >= MAX_DOCS_PER_ENTRY) {
                    chunks.add(new ArrayList<>());
                }
                chunks.get(chunks.size() - 1).add(new DocVer(docId, m.version));
            }
        }

        // 2) 新批次写入重建后的条目
        List<Long> oldBatches = new ArrayList<>();
        for (BatchRow b : store.batches()) if (b.epoch() == epoch) oldBatches.add(b.batchId());

        while (true) {
            int idx = store.nextEpochIndex(epoch);
            try {
                byte[] bk = KeyDerivation.batchKey(gk, idx);
                List<LabelValue> entries = new ArrayList<>();
                for (Map.Entry<String, List<List<DocVer>>> e : rebuilt.entrySet()) {
                    for (int c = 0; c < e.getValue().size(); c++) {
                        byte[] label = KeyDerivation.label(bk, e.getKey() + "#" + c, ik);
                        EntryPayload p = new EntryPayload();
                        for (DocVer dv : e.getValue().get(c)) p.add(dv.docId(), dv.version());
                        entries.add(new LabelValue(label,
                                Pad.seal(KeyDerivation.entryKey(gk, label), p.encode(),
                                        Aad.entry(label, epoch), EntryPayload.BUCKET_SIZES)));
                    }
                }
                store.compact(new CompactRequest(epoch, idx, entries, oldBatches));
                return idx;
            } catch (ConflictException race) {
                // 并发写入导致序号变化，重试
            }
        }
    }

    // ================================================================ 辅助

    public Stats stats() { return store.stats(); }

    public List<MemberRow> members() { return store.members(); }

    public KeyRing keyRing() { return ring; }

    public MemberKeys keys() { return keys; }

    public byte[] uid() { return ring.uid(); }

    public int epoch() { return currentEpoch(); }

    /** 客户端状态大小（字节），用于说明"客户端只保存很少的状态"。 */
    public int clientStateBytes() {
        return ring.stateBytes() + keys.signPubEnc().length + keys.kxPubEnc().length;
    }

    private void requireAdmin() {
        require(new Perm(false, false, false, true), "成员管理");
        if (!ring.isAdmin()) throw new AccessDeniedException("需要管理员主密钥");
    }

    private int currentEpoch() {
        VaultRow v = store.vault();
        if (v == null) throw new IllegalStateException("云端库不存在");
        return v.epoch();
    }

    /** 世代被轮换后，成员需从自己的封装里补齐新世代密钥。 */
    private void requireEpochKey() {
        int cur = currentEpoch();
        if (ring.has(cur)) return;
        for (EnvelopeRow e : store.envelopesFor(keys.memberId())) {
            if (e.epoch() != cur) continue;
            try {
                ring.putEpoch(e.epoch(), KeyWrap.unwrap(keys.kxPrivate(),
                        new KeyWrap.Envelope(e.ephemeralPub(), e.wrapped()),
                        Aad.envelope(e.epoch(), keys.memberId())));
            } catch (CryptoException ignore) { }
        }
        if (!ring.has(cur)) throw new AccessDeniedException("缺少第 " + cur + " 世代密钥（可能已被吊销）");
    }

    private DocMeta loadMeta(byte[] docId) {
        DocRow row = store.getDoc(docId);
        if (row == null) return null;
        return DocMeta.decode(openMeta(KeyDerivation.metaKey(ring.groupKey(row.epoch()), docId),
                row.meta(), Aad.meta(docId, row.epoch())));
    }

    private byte[] sealMeta(byte[] docId, DocMeta m, int epoch) {
        byte[] plain = Zip.deflate(m.encode());
        return Pad.seal(KeyDerivation.metaKey(ring.groupKey(epoch), docId), plain,
                Aad.meta(docId, epoch), new int[] {256, 512, 1024, 2048, 4096, 16384, 65536});
    }

    private byte[] sealBody(byte[] docId, String body, int epoch) {
        byte[] plain = Zip.deflate(body == null ? new byte[0] : Bytes.utf8(body));
        return Pad.seal(KeyDerivation.docKey(ring.groupKey(epoch), docId), plain,
                Aad.doc(docId, epoch), BODY_BUCKETS);
    }

    /** 正文容量桶：压缩后通常落在 512B-4KB，长文书按 2 倍递增再放大档。 */
    private static final int[] BODY_BUCKETS =
            {256, 512, 1024, 2048, 4096, 8192, 16384, 65536, 262144, 1_048_576, 4_194_304};

    private static byte[] openMeta(byte[] key, byte[] ct, byte[] aad) {
        return Zip.inflate(Pad.open(key, ct, aad), 32 * 1024 * 1024);
    }

    private static EnvelopeRow wrapFor(java.security.PublicKey pub, byte[] gk, int epoch, byte[] memberId) {
        KeyWrap.Envelope env = KeyWrap.wrap(pub, gk, Aad.envelope(epoch, memberId));
        return new EnvelopeRow(epoch, memberId, env.ephemeralPublic(), env.ciphertext());
    }

    private record ByteArrayKey(byte[] bytes) {
        @Override public boolean equals(Object o) {
            return o instanceof ByteArrayKey k && Arrays.equals(bytes, k.bytes);
        }
        @Override public int hashCode() { return Arrays.hashCode(bytes); }
    }
}
