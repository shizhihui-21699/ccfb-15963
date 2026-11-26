package com.legalvault.server;

import com.legalvault.server.ServerModel.*;

import java.util.*;

/** 纯内存云端存储，语义与 {@link SqliteStore} 一致，用于测试与快速演示。 */
public final class MemoryStore implements Store {
    private final Map<String, EntryRow> entries = new LinkedHashMap<>();
    private final Map<String, DocRow> docs = new LinkedHashMap<>();
    private final Map<String, MemberRow> members = new LinkedHashMap<>();
    private final Map<String, EnvelopeRow> envelopes = new LinkedHashMap<>();
    private final List<BatchRow> batches = new ArrayList<>();
    private final List<AuditRow> audit = new ArrayList<>();
    private final Set<String> nonces = new HashSet<>();
    private VaultRow vault;
    private long batchSeq = 0;

    private static String k(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    @Override public synchronized VaultRow vault() { return vault; }

    @Override public synchronized void putVault(VaultRow v) { vault = v; }

    @Override public synchronized MemberRow getMember(byte[] memberId) { return members.get(k(memberId)); }

    @Override public synchronized List<MemberRow> members() { return new ArrayList<>(members.values()); }

    @Override public synchronized void putMember(MemberRow m) { members.put(k(m.memberId()), m); }

    @Override public synchronized void putEnvelopes(List<EnvelopeRow> rows) {
        for (EnvelopeRow e : rows) envelopes.put(e.epoch() + ":" + k(e.memberId()), e);
    }

    @Override public synchronized void deleteEnvelopes(byte[] memberId) {
        envelopes.keySet().removeIf(key -> key.endsWith(":" + k(memberId)));
    }

    @Override public synchronized List<EnvelopeRow> envelopes(int epoch) {
        List<EnvelopeRow> out = new ArrayList<>();
        for (EnvelopeRow e : envelopes.values()) if (e.epoch() == epoch) out.add(e);
        return out;
    }

    @Override public synchronized List<EnvelopeRow> envelopesFor(byte[] memberId) {
        List<EnvelopeRow> out = new ArrayList<>();
        for (EnvelopeRow e : envelopes.values()) if (Arrays.equals(e.memberId(), memberId)) out.add(e);
        return out;
    }

    @Override public synchronized List<BatchRow> batches() { return new ArrayList<>(batches); }

    @Override public synchronized BatchRow latestBatch() {
        return batches.isEmpty() ? null : batches.get(batches.size() - 1);
    }

    @Override public synchronized int nextEpochIndex(int epoch) {
        int n = 0;
        for (BatchRow b : batches) if (b.epoch() == epoch) n++;
        return n;
    }

    @Override public synchronized long flush(FlushRequest req) {
        if (nextEpochIndex(req.epoch()) != req.expectedEpochIndex()) {
            throw new ConflictException("世代内批次序号冲突");
        }
        long id = ++batchSeq;
        batches.add(new BatchRow(id, req.epoch(), req.expectedEpochIndex(), System.currentTimeMillis()));
        for (LabelValue e : req.entries()) {
            entries.put(k(e.label()), new EntryRow(e.label(), id, req.epoch(), e.ciphertext()));
        }
        for (DocRow d : req.docs()) docs.put(k(d.docId()), d);
        return id;
    }

    @Override public synchronized long compact(CompactRequest req) {
        if (nextEpochIndex(req.epoch()) != req.expectedEpochIndex()) {
            throw new ConflictException("世代内批次序号冲突");
        }
        long id = ++batchSeq;
        batches.add(new BatchRow(id, req.epoch(), req.expectedEpochIndex(), System.currentTimeMillis()));
        for (LabelValue e : req.entries()) {
            entries.put(k(e.label()), new EntryRow(e.label(), id, req.epoch(), e.ciphertext()));
        }
        dropBatches(req.dropBatches());
        return id;
    }

    @Override public synchronized int dropBatches(List<Long> batchIds) {
        if (batchIds.isEmpty()) return 0;
        Set<Long> drop = new HashSet<>(batchIds);
        int before = entries.size();
        entries.values().removeIf(e -> drop.contains(e.batchId()));
        batches.removeIf(b -> drop.contains(b.batchId()));
        return before - entries.size();
    }

    @Override public synchronized void apply(Mutation m) {
        for (DocRow d : m.upsertDocs()) docs.put(k(d.docId()), d);
        for (byte[] id : m.deleteDocs()) docs.remove(k(id));
    }

    @Override public synchronized List<EntryRow> getEntries(List<byte[]> labels) {
        List<EntryRow> out = new ArrayList<>(labels.size());
        for (byte[] l : labels) out.add(entries.get(k(l)));
        return out;
    }

    @Override public synchronized DocRow getDoc(byte[] docId) { return docs.get(k(docId)); }

    @Override public synchronized List<DocRow> getMetas(List<byte[]> docIds) {
        List<DocRow> out = new ArrayList<>(docIds.size());
        for (byte[] id : docIds) {
            DocRow d = docs.get(k(id));
            out.add(d == null ? null : new DocRow(d.docId(), d.epoch(), d.meta(), new byte[0], d.updatedAt()));
        }
        return out;
    }

    @Override public synchronized List<DocRow> getDocs(List<byte[]> docIds) {
        List<DocRow> out = new ArrayList<>(docIds.size());
        for (byte[] id : docIds) out.add(docs.get(k(id)));
        return out;
    }

    @Override public synchronized List<byte[]> allDocIds() {
        List<byte[]> out = new ArrayList<>(docs.size());
        for (DocRow d : docs.values()) out.add(d.docId());
        return out;
    }

    @Override public synchronized void appendAudit(AuditRow a) { audit.add(a); }

    @Override public synchronized List<AuditRow> audit() { return new ArrayList<>(audit); }

    @Override public synchronized boolean useNonce(byte[] memberId, long nonce) {
        return nonces.add(k(memberId) + ":" + nonce);
    }

    @Override public synchronized Stats stats() {
        long active = members.values().stream().filter(m -> !m.revoked()).count();
        return new Stats(batches.size(), entries.size(), docs.size(), active, vault == null ? 0 : vault.epoch());
    }

    @Override public void close() { }

    public synchronized int entryCount() { return entries.size(); }

    /** 测试/审计辅助：枚举云端可见的全部索引条目（字面意义上的"服务商视角"）。 */
    public synchronized List<EntryRow> allEntries() { return new ArrayList<>(entries.values()); }

    /** 测试辅助：模拟恶意云端篡改审计记录。 */
    public synchronized void tamperAuditForTest(int index, AuditRow row) {
        audit.set(index, row);
    }
}
