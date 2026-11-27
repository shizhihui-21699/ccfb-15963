package org.lawfirm.dsse;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Compact binary encoding of a case document together with the index terms it was written under.
 *
 * <p>The terms ride inside the encrypted blob, which is what lets the client modify or delete a
 * document without keeping a per-document map of its own: it fetches the blob by pseudonym,
 * decrypts it, and reads both the text and the terms back. The client's persistent state therefore
 * stays proportional to the number of distinct terms, not to the number of documents. Any lawyer
 * who holds the firm key can do this, so a document indexed by one member can be modified or
 * deleted by another.
 *
 * <p>{@code version} is the firm's logical clock value at the moment the blob was written; it is
 * the document's "birth certificate" and is what makes a re-indexed document newer than the delete
 * that preceded it.
 */
final class DocBlob {

    static final int VERSION = 3;

    private DocBlob() {
    }

    static byte[] encode(CaseDocument doc, long version, Set<String> terms) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bos);
            out.writeInt(VERSION);
            out.writeLong(version);
            writeString(out, doc.docId());
            writeString(out, doc.title());
            writeString(out, doc.body());
            out.writeInt(doc.parties().size());
            for (String p : doc.parties()) {
                writeString(out, p);
            }
            out.writeInt(terms.size());
            for (String t : terms) {
                writeString(out, t);
            }
            out.flush();
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static Decoded decode(byte[] data) {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            int fmt = in.readInt();
            if (fmt != VERSION) {
                throw new IllegalArgumentException("unsupported doc blob version " + fmt);
            }
            long version = in.readLong();
            String docId = readString(in);
            String title = readString(in);
            String body = readString(in);
            int n = in.readInt();
            Set<String> parties = new LinkedHashSet<>();
            for (int i = 0; i < n; i++) {
                parties.add(readString(in));
            }
            int t = in.readInt();
            Set<String> terms = new LinkedHashSet<>();
            for (int i = 0; i < t; i++) {
                terms.add(readString(in));
            }
            return new Decoded(new CaseDocument(docId, title, body, parties), version, terms);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    record Decoded(CaseDocument document, long version, Set<String> terms) {
    }

    private static void writeString(DataOutputStream out, String s) throws IOException {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        out.writeInt(b.length);
        out.write(b);
    }

    private static String readString(DataInputStream in) throws IOException {
        byte[] b = new byte[in.readInt()];
        in.readFully(b);
        return new String(b, StandardCharsets.UTF_8);
    }
}
