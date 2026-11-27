package org.lawfirm.dsse;

import java.util.Map;
import java.util.TreeMap;

/**
 * Per-term client state: the generation currently being appended to, how many entries it holds, and
 * the entry counts of finished generations that have not yet been compacted away.
 *
 * <p>The finished counts are what lets the client rebuild a finished chain's cover when it compacts
 * or searches again. They stay tiny because compaction merges finished generations back down to
 * one, and a term only accumulates finished generations between two compactions.
 */
public record TermState(long currentEpoch, long currentCount, TreeMap<Long, Long> finishedCounts) {

    public TermState {
        if (currentEpoch < 0 || currentCount < 0) {
            throw new IllegalArgumentException("negative term state");
        }
        finishedCounts = new TreeMap<>(finishedCounts);
    }

    public static TermState empty() {
        return new TermState(0, 0, new TreeMap<>());
    }

    /** Count of entries in generation {@code epoch}, whether finished or current. */
    public long countOf(long epoch) {
        if (epoch == currentEpoch) {
            return currentCount;
        }
        return finishedCounts.getOrDefault(epoch, 0L);
    }

    /** Records that the current generation is complete and a new one starts empty. */
    public TermState freeze() {
        TreeMap<Long, Long> f = new TreeMap<>(finishedCounts);
        if (currentCount > 0) {
            f.put(currentEpoch, currentCount);
        }
        return new TermState(currentEpoch + 1, 0, f);
    }

    /** Appends one entry to the current generation. */
    public TermState append() {
        return new TermState(currentEpoch, currentCount + 1, finishedCounts);
    }

    /**
     * Replaces every generation up to {@code newEpoch} with a single chain of {@code newCount}
     * entries. Used by compaction.
     */
    public TermState compactedTo(long newEpoch, long newCount) {
        return new TermState(newEpoch, newCount, new TreeMap<>());
    }

    /** All generations with a non-zero entry count, oldest first. */
    public Map<Long, Long> generations() {
        TreeMap<Long, Long> all = new TreeMap<>(finishedCounts);
        if (currentCount > 0) {
            all.put(currentEpoch, currentCount);
        }
        return all;
    }
}
