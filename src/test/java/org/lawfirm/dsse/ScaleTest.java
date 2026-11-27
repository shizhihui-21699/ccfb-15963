package org.lawfirm.dsse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Scale sanity: a few hundred thousand documents indexed incrementally, with the client state and
 * index sizes checked to stay sane. Marked with a generous time budget so it is not flaky on slow
 * machines, but it is a real workload, not a mock.
 */
class ScaleTest {

    private static final org.lawfirm.dsse.zh.TermExtractor EXTRACTOR =
            org.lawfirm.dsse.zh.TermExtractor.createDefault();

    private static final String[] SURNAMES = {"张", "王", "李", "赵", "刘", "陈", "杨", "黄", "周", "吴"};
    private static final String[] GIVEN = {"伟", "芳", "娜", "敏", "静", "强", "磊", "洋", "艳", "杰"};
    private static final String[] CAUSES = {"民间借贷纠纷", "房屋买卖合同纠纷", "离婚纠纷", "劳动争议",
            "机动车交通事故责任纠纷", "知识产权侵权", "建设工程施工合同纠纷"};

    private static String name(Random r) {
        return SURNAMES[r.nextInt(SURNAMES.length)] + GIVEN[r.nextInt(GIVEN.length)];
    }

    @Test
    void hundredsOfThousandsOfDocumentsIncrementally() {
        int n = 200_000;
        long t0 = System.nanoTime();
        FirmKeys keys = FirmKeys.generate();
        Server server = new Server(keys);
        ClientState state = new ClientState();
        SearchableEngine e = new SearchableEngine(keys, server, state, EXTRACTOR);

        Random r = new Random(1234);
        String watchName = null;
        int watchCount = 0;
        for (int i = 0; i < n; i++) {
            String p = name(r);
            String cause = CAUSES[r.nextInt(CAUSES.length)];
            String body = p + " 与 " + name(r) + " 因" + cause + "诉至法院";
            e.index(new CaseDocument("CASE-" + i, cause, body, Set.of(p)));
            if (watchName == null) {
                watchName = p;
            }
            if (p.equals(watchName)) {
                watchCount++;
            }
        }
        double indexSec = (System.nanoTime() - t0) / 1e9;

        byte[] clientState = e.serializedClientState();
        int terms = e.termCount();
        int entries = e.indexSize();

        long t1 = System.nanoTime();
        int found = e.search(watchName, Integer.MAX_VALUE).size();
        double searchSec = (System.nanoTime() - t1) / 1e9;

        System.out.printf(
                "indexed %,d docs in %.1fs; terms=%,d entries=%,d clientState=%,d bytes; "
                        + "search '%s' -> %d docs in %.3fs%n",
                n, indexSec, terms, entries, clientState.length, watchName, found, searchSec);

        assertEquals(n, e.liveDocumentCount());
        // The client state is per-term, not per-document: vastly smaller than the corpus.
        assertTrue(clientState.length < 2_000_000,
                "client state should stay small for 200k docs, was " + clientState.length);
        // Every occurrence of the watched name must be found.
        assertTrue(found >= watchCount, "expected at least " + watchCount + " hits, got " + found);
    }
}
