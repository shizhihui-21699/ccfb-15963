package org.lawfirm.dsse.crypto;

import java.util.ArrayList;
import java.util.List;

/**
 * GGM pseudorandom function over a binary tree of depth {@link #DEPTH}, together with the range
 * covering used by the Diana constrained PRF (Bost, Minaud, Ohrimenko, CCS'17, §5.2).
 *
 * <p>Leaf {@code i} is {@code F(K, i) = G_{b_{D-1}}(...G_{b_0}(K))} where {@code b} is the
 * {@code D}-bit binary representation of {@code i} (MSB first). The PRG is
 * {@code G(k) = (HMAC(k,"G0"), HMAC(k,"G1"))}, i.e. two independent 256-bit halves.
 *
 * <p>A constrained key for the range {@code [0, c-1]} is the canonical set of perfect subtrees
 * covering that range. It allows evaluating exactly the leaves {@code 0..c-1} and no other leaf;
 * in particular the server that holds it cannot compute the next leaf {@code c}, which is what
 * gives Diana its forward privacy.
 */
public final class Ggm {

    /**
     * Maximum chain length is 2^DEPTH entries per keyword per generation. 24 bits (16.7M) is far
     * above the number of documents a single keyword can match in one generation for this domain,
     * while keeping each leaf evaluation to 24 HMAC calls.
     */
    public static final int DEPTH = 24;

    private Ggm() {
    }

    /** A subtree of the GGM tree: all leaves with the given {@code depth}-bit prefix. */
    public record Node(int depth, long prefix, byte[] key) {
    }

    private static final byte[] D0 = Bytes.utf8("ggm:G0");
    private static final byte[] D1 = Bytes.utf8("ggm:G1");

    private static byte[] g0(byte[] key) {
        return Hmac.mac(key, D0);
    }

    private static byte[] g1(byte[] key) {
        return Hmac.mac(key, D1);
    }

    /** Evaluates the PRF at {@code index}. */
    public static byte[] leaf(byte[] root, long index) {
        if (index < 0 || index >= (1L << DEPTH)) {
            throw new IllegalArgumentException("index out of GGM range: " + index);
        }
        byte[] k = root;
        for (int bit = DEPTH - 1; bit >= 0; bit--) {
            k = ((index >>> bit) & 1L) == 0 ? g0(k) : g1(k);
        }
        return k;
    }

    /** Canonical subtree cover of the leaf range {@code [0, count-1]}. */
    public static List<Node> cover(byte[] root, long count) {
        if (count < 0 || count > (1L << DEPTH)) {
            throw new IllegalArgumentException("count out of GGM range: " + count);
        }
        List<Node> out = new ArrayList<>();
        coverRec(root, count, 0, 0L, out);
        return out;
    }

    private static void coverRec(byte[] key, long count, int depth, long prefix, List<Node> out) {
        long start = prefix << (DEPTH - depth);
        long size = 1L << (DEPTH - depth);
        if (start + size <= count) {
            out.add(new Node(depth, prefix, key));
            return;
        }
        if (start >= count || depth == DEPTH) {
            return;
        }
        coverRec(g0(key), count, depth + 1, prefix << 1, out);
        coverRec(g1(key), count, depth + 1, (prefix << 1) | 1L, out);
    }

    /** Receives every leaf a constrained key can evaluate. */
    @FunctionalInterface
    public interface LeafSink {
        void accept(long index, byte[] leafKey);
    }

    /** Expands one constrained subtree into its leaves, in ascending index order. */
    public static void expand(Node node, LeafSink sink) {
        expandRec(node.key(), node.depth(), node.prefix(), sink);
    }

    private static void expandRec(byte[] key, int depth, long prefix, LeafSink sink) {
        if (depth == DEPTH) {
            sink.accept(prefix, key);
            return;
        }
        expandRec(g0(key), depth + 1, prefix << 1, sink);
        expandRec(g1(key), depth + 1, (prefix << 1) | 1L, sink);
    }

    /** First leaf index covered by a node (inclusive). */
    public static long rangeStart(Node node) {
        return node.prefix() << (DEPTH - node.depth());
    }

    /** Number of leaves covered by a node. */
    public static long rangeSize(Node node) {
        return 1L << (DEPTH - node.depth());
    }
}
