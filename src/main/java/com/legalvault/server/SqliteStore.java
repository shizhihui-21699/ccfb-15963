package com.legalvault.server;

import com.legalvault.server.ServerModel.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.*;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * SQLite 实现的云端存储。所有业务列均为 BLOB 密文/伪随机标签。
 * <p>设计要点：
 * <ul>
 *   <li>{@link #flush} 单事务完成"世代内序号 CAS + 建批次 + 条目写入 + 文档写入"，
 *       检索永远不会读到半成品索引。</li>
 *   <li>批次内容不可变（协议层禁止向已有批次追加），因此没有"更新条目"的写放大。</li>
 *   <li>主键点查（WITHOUT ROWID）使几十万文档的增量写入与检索为 O(log n)。</li>
 * </ul>
 */
public final class SqliteStore implements Store {
    private final Connection conn;
    private final Path path;

    public SqliteStore(Path dbFile) {
        this.path = dbFile;
        try {
            if (dbFile.getParent() != null) Files.createDirectories(dbFile.getParent());
            conn = DriverManager.getConnection("jdbc:sqlite:" + dbFile.toAbsolutePath());
            conn.setAutoCommit(true);
            try (Statement st = conn.createStatement()) {
                st.execute("PRAGMA journal_mode=WAL");
                st.execute("PRAGMA synchronous=NORMAL");
                st.execute("PRAGMA temp_store=MEMORY");
                st.execute("PRAGMA cache_size=-131072");
                st.execute("PRAGMA mmap_size=268435456");
            }
            migrate();
        } catch (Exception e) {
            throw new IllegalStateException("打开云端存储失败: " + e.getMessage(), e);
        }
    }

    private void migrate() throws SQLException {
        try (Statement st = conn.createStatement()) {
            st.executeUpdate("CREATE TABLE IF NOT EXISTS vault (id INTEGER PRIMARY KEY CHECK(id=1), " +
                    "uid BLOB NOT NULL, epoch INTEGER NOT NULL, created_at INTEGER NOT NULL)");
            st.executeUpdate("CREATE TABLE IF NOT EXISTS members (member_id BLOB PRIMARY KEY, " +
                    "sign_pub BLOB NOT NULL, kx_pub BLOB NOT NULL, display_name TEXT NOT NULL, " +
                    "perms INTEGER NOT NULL, added_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)");
            st.executeUpdate("CREATE TABLE IF NOT EXISTS envelopes (epoch INTEGER NOT NULL, " +
                    "member_id BLOB NOT NULL, ephemeral_pub BLOB NOT NULL, wrapped BLOB NOT NULL, " +
                    "PRIMARY KEY(epoch, member_id)) WITHOUT ROWID");
            st.executeUpdate("CREATE TABLE IF NOT EXISTS batches (batch_id INTEGER PRIMARY KEY, " +
                    "epoch INTEGER NOT NULL, epoch_index INTEGER NOT NULL, created_at INTEGER NOT NULL)");
            st.executeUpdate("CREATE UNIQUE INDEX IF NOT EXISTS batches_epoch_idx ON batches(epoch, epoch_index)");
            st.executeUpdate("CREATE TABLE IF NOT EXISTS entries (label BLOB PRIMARY KEY, " +
                    "batch_id INTEGER NOT NULL, epoch INTEGER NOT NULL, ciphertext BLOB NOT NULL) WITHOUT ROWID");
            st.executeUpdate("CREATE INDEX IF NOT EXISTS entries_batch ON entries(batch_id)");
            st.executeUpdate("CREATE TABLE IF NOT EXISTS docs (doc_id BLOB PRIMARY KEY, epoch INTEGER NOT NULL, " +
                    "meta BLOB NOT NULL, body BLOB NOT NULL, updated_at INTEGER NOT NULL) WITHOUT ROWID");
            st.executeUpdate("CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, " +
                    "member_id BLOB NOT NULL, op INTEGER NOT NULL, digest BLOB NOT NULL, nonce INTEGER NOT NULL, " +
                    "prev_hash BLOB NOT NULL, hash BLOB NOT NULL, sig BLOB NOT NULL)");
            st.executeUpdate("CREATE TABLE IF NOT EXISTS nonces (member_id BLOB NOT NULL, nonce INTEGER NOT NULL, " +
                    "PRIMARY KEY(member_id, nonce)) WITHOUT ROWID");
        }
    }

    // ---------------------------------------------------------------- 库与成员

    @Override
    public synchronized VaultRow vault() {
        try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery("SELECT * FROM vault WHERE id=1")) {
            return rs.next() ? new VaultRow(rs.getBytes("uid"), rs.getInt("epoch"), rs.getLong("created_at")) : null;
        } catch (SQLException e) {
            throw wrap("读取库元数据失败", e);
        }
    }

    @Override
    public synchronized void putVault(VaultRow v) {
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO vault(id, uid, epoch, created_at) VALUES(1,?,?,?) " +
                        "ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch")) {
            ps.setBytes(1, v.uid());
            ps.setInt(2, v.epoch());
            ps.setLong(3, v.createdAt());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw wrap("写入库元数据失败", e);
        }
    }

    @Override
    public synchronized MemberRow getMember(byte[] memberId) {
        try (PreparedStatement ps = conn.prepareStatement("SELECT * FROM members WHERE member_id=?")) {
            ps.setBytes(1, memberId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? readMember(rs) : null;
            }
        } catch (SQLException e) {
            throw wrap("读取成员失败", e);
        }
    }

    @Override
    public synchronized List<MemberRow> members() {
        List<MemberRow> out = new ArrayList<>();
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT * FROM members ORDER BY added_at")) {
            while (rs.next()) out.add(readMember(rs));
        } catch (SQLException e) {
            throw wrap("枚举成员失败", e);
        }
        return out;
    }

    private static MemberRow readMember(ResultSet rs) throws SQLException {
        return new MemberRow(rs.getBytes("member_id"), rs.getBytes("sign_pub"), rs.getBytes("kx_pub"),
                rs.getString("display_name"), rs.getInt("perms"), rs.getLong("added_at"),
                rs.getInt("revoked") != 0);
    }

    @Override
    public synchronized void putMember(MemberRow m) {
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO members(member_id, sign_pub, kx_pub, display_name, perms, added_at, revoked) " +
                        "VALUES(?,?,?,?,?,?,?) ON CONFLICT(member_id) DO UPDATE SET sign_pub=excluded.sign_pub, " +
                        "kx_pub=excluded.kx_pub, display_name=excluded.display_name, perms=excluded.perms, " +
                        "revoked=excluded.revoked")) {
            ps.setBytes(1, m.memberId());
            ps.setBytes(2, m.signPub());
            ps.setBytes(3, m.kxPub());
            ps.setString(4, m.displayName());
            ps.setInt(5, m.perms());
            ps.setLong(6, m.addedAt());
            ps.setInt(7, m.revoked() ? 1 : 0);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw wrap("写入成员失败", e);
        }
    }

    @Override
    public synchronized void putEnvelopes(List<EnvelopeRow> rows) {
        if (rows.isEmpty()) return;
        try {
            conn.setAutoCommit(false);
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO envelopes(epoch, member_id, ephemeral_pub, wrapped) VALUES(?,?,?,?) " +
                            "ON CONFLICT(epoch, member_id) DO UPDATE SET ephemeral_pub=excluded.ephemeral_pub, " +
                            "wrapped=excluded.wrapped")) {
                for (EnvelopeRow e : rows) {
                    ps.setInt(1, e.epoch());
                    ps.setBytes(2, e.memberId());
                    ps.setBytes(3, e.ephemeralPub());
                    ps.setBytes(4, e.wrapped());
                    ps.addBatch();
                }
                ps.executeBatch();
            }
            conn.commit();
        } catch (SQLException e) {
            rollbackQuietly();
            throw wrap("写入密钥封装失败", e);
        } finally {
            autoCommitQuietly();
        }
    }

    @Override
    public synchronized void deleteEnvelopes(byte[] memberId) {
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM envelopes WHERE member_id=?")) {
            ps.setBytes(1, memberId);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw wrap("删除密钥封装失败", e);
        }
    }

    @Override
    public synchronized List<EnvelopeRow> envelopes(int epoch) {
        List<EnvelopeRow> out = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT epoch, member_id, ephemeral_pub, wrapped FROM envelopes WHERE epoch=? ORDER BY member_id")) {
            ps.setInt(1, epoch);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) out.add(new EnvelopeRow(rs.getInt(1), rs.getBytes(2), rs.getBytes(3), rs.getBytes(4)));
            }
        } catch (SQLException e) {
            throw wrap("读取密钥封装失败", e);
        }
        return out;
    }

    @Override
    public synchronized List<EnvelopeRow> envelopesFor(byte[] memberId) {
        List<EnvelopeRow> out = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT epoch, member_id, ephemeral_pub, wrapped FROM envelopes WHERE member_id=? ORDER BY epoch")) {
            ps.setBytes(1, memberId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) out.add(new EnvelopeRow(rs.getInt(1), rs.getBytes(2), rs.getBytes(3), rs.getBytes(4)));
            }
        } catch (SQLException e) {
            throw wrap("读取密钥封装失败", e);
        }
        return out;
    }

    // ---------------------------------------------------------------- 批次

    @Override
    public synchronized List<BatchRow> batches() {
        List<BatchRow> out = new ArrayList<>();
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT * FROM batches ORDER BY batch_id")) {
            while (rs.next()) out.add(readBatch(rs));
        } catch (SQLException e) {
            throw wrap("枚举批次失败", e);
        }
        return out;
    }

    @Override
    public synchronized BatchRow latestBatch() {
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT * FROM batches ORDER BY batch_id DESC LIMIT 1")) {
            return rs.next() ? readBatch(rs) : null;
        } catch (SQLException e) {
            throw wrap("读取最新批次失败", e);
        }
    }

    private static BatchRow readBatch(ResultSet rs) throws SQLException {
        return new BatchRow(rs.getLong("batch_id"), rs.getInt("epoch"), rs.getInt("epoch_index"),
                rs.getLong("created_at"));
    }

    @Override
    public synchronized int nextEpochIndex(int epoch) {
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT COUNT(*) FROM batches WHERE epoch=?")) {
            ps.setInt(1, epoch);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getInt(1);
            }
        } catch (SQLException e) {
            throw wrap("统计世代批次失败", e);
        }
    }

    // ---------------------------------------------------------------- 原子写入

    @Override
    public synchronized long flush(FlushRequest req) {
        try {
            conn.setAutoCommit(false);
            if (nextEpochIndex(req.epoch()) != req.expectedEpochIndex()) {
                throw new com.legalvault.server.ConflictException("世代内批次序号冲突，请重试");
            }
            long batchId;
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO batches(epoch, epoch_index, created_at) VALUES(?,?,?)")) {
                ps.setInt(1, req.epoch());
                ps.setInt(2, req.expectedEpochIndex());
                ps.setLong(3, System.currentTimeMillis());
                ps.executeUpdate();
            }
            try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery("SELECT last_insert_rowid()")) {
                rs.next();
                batchId = rs.getLong(1);
            }
            insertEntries(req.entries(), batchId, req.epoch());
            upsertDocs(req.docs());
            conn.commit();
            return batchId;
        } catch (com.legalvault.server.ConflictException ce) {
            rollbackQuietly();
            throw ce;
        } catch (SQLException e) {
            rollbackQuietly();
            throw wrap("提交批次失败", e);
        } finally {
            autoCommitQuietly();
        }
    }

    @Override
    public synchronized void apply(Mutation m) {
        try {
            conn.setAutoCommit(false);
            upsertDocs(m.upsertDocs());
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM docs WHERE doc_id=?")) {
                for (byte[] id : m.deleteDocs()) {
                    ps.setBytes(1, id);
                    ps.addBatch();
                }
                ps.executeBatch();
            }
            conn.commit();
        } catch (SQLException e) {
            rollbackQuietly();
            throw wrap("提交变更失败", e);
        } finally {
            autoCommitQuietly();
        }
    }

    @Override
    public synchronized long compact(CompactRequest req) {
        long batchId = doCompact(req);
        reclaimSpace();
        return batchId;
    }

    private long doCompact(CompactRequest req) {
        try {
            conn.setAutoCommit(false);
            if (nextEpochIndex(req.epoch()) != req.expectedEpochIndex()) {
                throw new ConflictException("世代内批次序号冲突，请重试");
            }
            long batchId;
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO batches(epoch, epoch_index, created_at) VALUES(?,?,?)")) {
                ps.setInt(1, req.epoch());
                ps.setInt(2, req.expectedEpochIndex());
                ps.setLong(3, System.currentTimeMillis());
                ps.executeUpdate();
            }
            try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery("SELECT last_insert_rowid()")) {
                rs.next();
                batchId = rs.getLong(1);
            }
            insertEntries(req.entries(), batchId, req.epoch());
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM entries WHERE batch_id=?")) {
                for (long id : req.dropBatches()) {
                    ps.setLong(1, id);
                    ps.addBatch();
                }
                ps.executeBatch();
            }
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM batches WHERE batch_id=?")) {
                for (long id : req.dropBatches()) {
                    ps.setLong(1, id);
                    ps.addBatch();
                }
                ps.executeBatch();
            }
            conn.commit();
            return batchId;
        } catch (ConflictException ce) {
            rollbackQuietly();
            throw ce;
        } catch (SQLException e) {
            rollbackQuietly();
            throw wrap("索引压实失败", e);
        } finally {
            autoCommitQuietly();
        }
    }

    @Override
    public synchronized int dropBatches(List<Long> batchIds) {
        if (batchIds.isEmpty()) return 0;
        int n = 0;
        try {
            conn.setAutoCommit(false);
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM entries WHERE batch_id=?")) {
                for (long id : batchIds) {
                    ps.setLong(1, id);
                    n += ps.executeUpdate();
                }
            }
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM batches WHERE batch_id=?")) {
                for (long id : batchIds) {
                    ps.setLong(1, id);
                    ps.executeUpdate();
                }
            }
            conn.commit();
        } catch (SQLException e) {
            rollbackQuietly();
            throw wrap("删除批次失败", e);
        } finally {
            autoCommitQuietly();
        }
        reclaimSpace();
        return n;
    }

    /**
     * 删除大量条目后回收磁盘空间。
     * <p>SQLite 删除行只会把页面放入空闲列表，文件本身不缩小；因此需要
     * WAL checkpoint 把 WAL 合并回主库，再用 VACUUM 重建文件。
     * VACUUM 是 O(库大小) 的重操作，只在压实/批量删除后调用。
     */
    private void reclaimSpace() {
        boolean wasAuto = true;
        try {
            wasAuto = conn.getAutoCommit();
            if (!wasAuto) conn.commit();
            try (Statement st = conn.createStatement()) {
                st.execute("PRAGMA wal_checkpoint(TRUNCATE)");
                st.execute("VACUUM");
            }
        } catch (SQLException e) {
            // 空间回收失败不影响正确性
        } finally {
            try { conn.setAutoCommit(wasAuto); } catch (SQLException ignored) { }
        }
    }

    private void insertEntries(List<LabelValue> entries, long batchId, int epoch) throws SQLException {
        if (entries.isEmpty()) return;
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO entries(label, batch_id, epoch, ciphertext) VALUES(?,?,?,?) " +
                        "ON CONFLICT(label) DO UPDATE SET batch_id=excluded.batch_id, epoch=excluded.epoch, " +
                        "ciphertext=excluded.ciphertext")) {
            for (LabelValue e : entries) {
                ps.setBytes(1, e.label());
                ps.setLong(2, batchId);
                ps.setInt(3, epoch);
                ps.setBytes(4, e.ciphertext());
                ps.addBatch();
            }
            ps.executeBatch();
        }
    }

    private void upsertDocs(List<DocRow> docs) throws SQLException {
        if (docs.isEmpty()) return;
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO docs(doc_id, epoch, meta, body, updated_at) VALUES(?,?,?,?,?) " +
                        "ON CONFLICT(doc_id) DO UPDATE SET epoch=excluded.epoch, meta=excluded.meta, " +
                        "body=excluded.body, updated_at=excluded.updated_at")) {
            for (DocRow d : docs) {
                ps.setBytes(1, d.docId());
                ps.setInt(2, d.epoch());
                ps.setBytes(3, d.meta());
                ps.setBytes(4, d.body());
                ps.setLong(5, d.updatedAt());
                ps.addBatch();
            }
            ps.executeBatch();
        }
    }

    // ---------------------------------------------------------------- 读取

    @Override
    public synchronized List<EntryRow> getEntries(List<byte[]> labels) {
        if (labels.isEmpty()) return List.of();
        Map<String, EntryRow> found = new HashMap<>(labels.size() * 2);
        // SQLite 对单条语句的参数个数有限制，按 400 分批做 IN 查询。
        int chunk = 400;
        for (int from = 0; from < labels.size(); from += chunk) {
            List<byte[]> part = labels.subList(from, Math.min(from + chunk, labels.size()));
            String placeholders = String.join(",", java.util.Collections.nCopies(part.size(), "?"));
            String sql = "SELECT label, batch_id, epoch, ciphertext FROM entries WHERE label IN (" + placeholders + ")";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                for (int i = 0; i < part.size(); i++) ps.setBytes(i + 1, part.get(i));
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        byte[] label = rs.getBytes(1);
                        found.put(Base64.getEncoder().encodeToString(label),
                                new EntryRow(label, rs.getLong(2), rs.getInt(3), rs.getBytes(4)));
                    }
                }
            } catch (SQLException e) {
                throw wrap("读取索引条目失败", e);
            }
        }
        // 按输入顺序返回；未命中处为 null，与 MemoryStore 语义一致
        List<EntryRow> out = new ArrayList<>(labels.size());
        for (byte[] label : labels) out.add(found.get(Base64.getEncoder().encodeToString(label)));
        return out;
    }

    @Override
    public synchronized DocRow getDoc(byte[] docId) {
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT epoch, meta, body, updated_at FROM docs WHERE doc_id=?")) {
            ps.setBytes(1, docId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? new DocRow(docId, rs.getInt(1), rs.getBytes(2), rs.getBytes(3), rs.getLong(4)) : null;
            }
        } catch (SQLException e) {
            throw wrap("读取文档失败", e);
        }
    }

    @Override
    public synchronized List<DocRow> getMetas(List<byte[]> docIds) {
        if (docIds.isEmpty()) return List.of();
        Map<String, DocRow> found = new HashMap<>(docIds.size() * 2);
        int chunk = 400;
        for (int from = 0; from < docIds.size(); from += chunk) {
            List<byte[]> part = docIds.subList(from, Math.min(from + chunk, docIds.size()));
            String placeholders = String.join(",", java.util.Collections.nCopies(part.size(), "?"));
            String sql = "SELECT doc_id, epoch, meta, updated_at FROM docs WHERE doc_id IN (" + placeholders + ")";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                for (int i = 0; i < part.size(); i++) ps.setBytes(i + 1, part.get(i));
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        byte[] id = rs.getBytes(1);
                        found.put(Base64.getEncoder().encodeToString(id),
                                new DocRow(id, rs.getInt(2), rs.getBytes(3), new byte[0], rs.getLong(4)));
                    }
                }
            } catch (SQLException e) {
                throw wrap("批量读取文档元数据失败", e);
            }
        }
        List<DocRow> out = new ArrayList<>(docIds.size());
        for (byte[] id : docIds) out.add(found.get(Base64.getEncoder().encodeToString(id)));
        return out;
    }

    @Override
    public synchronized List<DocRow> getDocs(List<byte[]> docIds) {
        List<DocRow> out = new ArrayList<>(docIds.size());
        if (docIds.isEmpty()) return out;
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT epoch, meta, body, updated_at FROM docs WHERE doc_id=?")) {
            for (byte[] id : docIds) {
                ps.setBytes(1, id);
                try (ResultSet rs = ps.executeQuery()) {
                    out.add(rs.next() ? new DocRow(id, rs.getInt(1), rs.getBytes(2), rs.getBytes(3), rs.getLong(4)) : null);
                }
            }
            return out;
        } catch (SQLException e) {
            throw wrap("批量读取文档失败", e);
        }
    }

    @Override
    public synchronized List<byte[]> allDocIds() {
        List<byte[]> out = new ArrayList<>();
        try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery("SELECT doc_id FROM docs")) {
            while (rs.next()) out.add(rs.getBytes(1));
        } catch (SQLException e) {
            throw wrap("枚举文档标识失败", e);
        }
        return out;
    }

    // ---------------------------------------------------------------- 审计与防重放

    @Override
    public synchronized void appendAudit(AuditRow a) {
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO audit(seq, ts, member_id, op, digest, nonce, prev_hash, hash, sig) " +
                        "VALUES(?,?,?,?,?,?,?,?,?)")) {
            ps.setLong(1, a.seq());
            ps.setLong(2, a.ts());
            ps.setBytes(3, a.memberId());
            ps.setInt(4, a.op());
            ps.setBytes(5, a.digest());
            ps.setLong(6, a.nonce());
            ps.setBytes(7, a.prevHash());
            ps.setBytes(8, a.hash());
            ps.setBytes(9, a.sig());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw wrap("写入审计失败", e);
        }
    }

    @Override
    public synchronized List<AuditRow> audit() {
        List<AuditRow> out = new ArrayList<>();
        try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery("SELECT * FROM audit ORDER BY seq")) {
            while (rs.next()) {
                out.add(new AuditRow(rs.getLong("seq"), rs.getLong("ts"), rs.getBytes("member_id"),
                        rs.getInt("op"), rs.getBytes("digest"), rs.getLong("nonce"),
                        rs.getBytes("prev_hash"), rs.getBytes("hash"), rs.getBytes("sig")));
            }
        } catch (SQLException e) {
            throw wrap("读取审计失败", e);
        }
        return out;
    }

    @Override
    public synchronized boolean useNonce(byte[] memberId, long nonce) {
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT OR IGNORE INTO nonces(member_id, nonce) VALUES(?,?)")) {
            ps.setBytes(1, memberId);
            ps.setLong(2, nonce);
            return ps.executeUpdate() == 1;
        } catch (SQLException e) {
            throw wrap("写入防重放序号失败", e);
        }
    }

    @Override
    public synchronized Stats stats() {
        try (Statement st = conn.createStatement()) {
            long batches = count(st, "SELECT COUNT(*) FROM batches");
            long entries = count(st, "SELECT COUNT(*) FROM entries");
            long docs = count(st, "SELECT COUNT(*) FROM docs");
            long members = count(st, "SELECT COUNT(*) FROM members WHERE revoked=0");
            int epoch = 0;
            try (ResultSet rs = st.executeQuery("SELECT epoch FROM vault WHERE id=1")) {
                if (rs.next()) epoch = rs.getInt(1);
            }
            return new Stats(batches, entries, docs, members, epoch);
        } catch (SQLException e) {
            throw wrap("统计失败", e);
        }
    }

    private static long count(Statement st, String sql) throws SQLException {
        try (ResultSet rs = st.executeQuery(sql)) {
            return rs.next() ? rs.getLong(1) : 0;
        }
    }

    @Override
    public synchronized void close() {
        try { conn.close(); } catch (SQLException ignored) { }
    }

    public Path path() {
        return path;
    }

    private void rollbackQuietly() {
        try { conn.rollback(); } catch (SQLException ignored) { }
    }

    private void autoCommitQuietly() {
        try { conn.setAutoCommit(true); } catch (SQLException ignored) { }
    }

    private static IllegalStateException wrap(String msg, SQLException e) {
        return new IllegalStateException(msg + ": " + e.getMessage(), e);
    }
}
