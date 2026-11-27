package org.lawfirm.dsse;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import org.junit.jupiter.api.Test;
import org.lawfirm.dsse.crypto.Bytes;

/** Several lawyers sharing one search capability without sharing long-lived secrets. */
class MultiUserTest {

    @Test
    void everyMemberRecoversTheSameMaster() {
        FirmKeys master = FirmKeys.generate();
        Firm firm = new Firm(master);
        KeyPair alice = firm.enroll("alice");
        KeyPair bob = firm.enroll("bob");

        FirmKeys a = Firm.unlock(firm.member("alice"), alice.getPrivate());
        FirmKeys b = Firm.unlock(firm.member("bob"), bob.getPrivate());

        assertArrayEquals(master.master(), a.master());
        assertArrayEquals(master.master(), b.master());
        // Derived protocol keys agree, so both can search the same index.
        assertArrayEquals(master.root("w:zw:张伟", 0), a.root("w:zw:张伟", 0));
    }

    @Test
    void aMemberCannotUnwrapAnotherMembersBlob() {
        Firm firm = new Firm(FirmKeys.generate());
        KeyPair alice = firm.enroll("alice");
        KeyPair bob = firm.enroll("bob");
        // Bob tries to open the blob published for Alice with his own private key.
        assertThrows(RuntimeException.class,
                () -> FirmKeys.unwrap(bob.getPrivate(), firm.member("alice").publicKey(),
                        firm.member("alice").wrappedMaster()));
        // Sanity: Alice can.
        FirmKeys.unwrap(alice.getPrivate(), firm.member("alice").publicKey(),
                firm.member("alice").wrappedMaster());
    }

    @Test
    void twoMembersCanSearchTheSameIndex() {
        FirmKeys master = FirmKeys.generate();
        Firm firm = new Firm(master);
        KeyPair alice = firm.enroll("alice");
        KeyPair bob = firm.enroll("bob");

        TermExtractorFactory factory = new TermExtractorFactory();
        // The firm-wide client state: shared and synchronized (one lock in production), not
        // per-member. This is what lets both lawyers maintain one index.
        ClientState sharedState = new ClientState();

        FirmKeys aliceKeys = Firm.unlock(firm.member("alice"), alice.getPrivate());
        Server server = new Server(aliceKeys);
        SearchableEngine aliceEngine = new SearchableEngine(aliceKeys, server, sharedState,
                factory.extractor());
        aliceEngine.index(new CaseDocument("d1", "借款合同", "张伟借款", java.util.Set.of("张伟")));

        // Bob builds his own client from his own key material and the shared firm state, and sees
        // the same index without being given Alice's private key.
        FirmKeys bobKeys = Firm.unlock(firm.member("bob"), bob.getPrivate());
        SearchableEngine bobEngine = new SearchableEngine(bobKeys, server, sharedState,
                factory.extractor());
        assertEquals(1, bobEngine.search("张伟", 10).size());
        // Bob can also write; Alice then sees his document.
        bobEngine.index(new CaseDocument("d2", "离婚纠纷", "李娜离婚", java.util.Set.of("李娜")));
        assertEquals(1, aliceEngine.search("李娜", 10).size());
    }

    @Test
    void rotationDropsRemovedMember() {
        Firm firm = new Firm(FirmKeys.generate());
        KeyPair alice = firm.enroll("alice");
        KeyPair carol = firm.enroll("carol");
        Firm rotated = firm.rotate(java.util.List.of("alice"));

        assertTrue(rotated.members().containsKey("alice"));
        assertFalse(rotated.members().containsKey("carol"));
        assertNotEquals(Bytes.hex(firm.keys().master()), Bytes.hex(rotated.keys().master()));
        // Alice still works after rotation; Carol's old blob no longer opens the new master.
        FirmKeys aliceKeys = Firm.unlock(rotated.member("alice"), alice.getPrivate());
        assertArrayEquals(rotated.keys().master(), aliceKeys.master());
        assertThrows(RuntimeException.class,
                () -> FirmKeys.unwrap(carol.getPrivate(), rotated.member("alice").publicKey(),
                        rotated.member("alice").wrappedMaster()));
    }

    @Test
    void aMemberCanModifyAndDeleteAnotherMembersDocument() {
        FirmKeys master = FirmKeys.generate();
        Firm firm = new Firm(master);
        KeyPair alice = firm.enroll("alice");
        KeyPair bob = firm.enroll("bob");
        var ex = new TermExtractorFactory().extractor();
        ClientState shared = new ClientState();

        FirmKeys ak = Firm.unlock(firm.member("alice"), alice.getPrivate());
        Server server = new Server(ak);
        SearchableEngine a = new SearchableEngine(ak, server, shared, ex);
        a.index(new CaseDocument("d1", "借款", "张伟借款", java.util.Set.of("张伟")));

        FirmKeys bk = Firm.unlock(firm.member("bob"), bob.getPrivate());
        SearchableEngine b = new SearchableEngine(bk, server, shared, ex);
        assertEquals(1, b.search("张伟", 10).size());
        // Bob modifies Alice's document; its old keyword must go away for Alice too.
        b.modify(new CaseDocument("d1", "离婚", "李娜离婚", java.util.Set.of("李娜")));
        assertEquals(0, a.search("张伟", 10).size());
        assertEquals(1, a.search("李娜", 10).size());
        // And Bob deletes it.
        b.delete("d1");
        assertEquals(0, a.search("李娜", 10).size());
        assertEquals(0, b.liveDocumentCount());
    }

    @Test
    void reindexAfterDeleteIsVisibleToEveryMember() {
        FirmKeys master = FirmKeys.generate();
        Firm firm = new Firm(master);
        KeyPair alice = firm.enroll("alice");
        var ex = new TermExtractorFactory().extractor();
        FirmKeys ak = Firm.unlock(firm.member("alice"), alice.getPrivate());
        Server server = new Server(ak);
        SearchableEngine a = new SearchableEngine(ak, server, new ClientState(), ex);

        a.index(new CaseDocument("d1", "借款", "张伟借款", java.util.Set.of("张伟")));
        a.delete("d1");
        assertEquals(0, a.search("张伟", 10).size());
        // Re-index the same id later: must come back, not stay shadowed by the delete.
        a.index(new CaseDocument("d1", "借款", "张伟再次借款", java.util.Set.of("张伟")));
        assertEquals(1, a.search("张伟", 10).size());
    }

    @Test
    void duplicateEnrollmentRejected() {
        Firm firm = new Firm(FirmKeys.generate());
        firm.enroll("alice");
        assertThrows(IllegalArgumentException.class, () -> firm.enroll("alice"));
    }

    /** Term extraction is heavy to build; share across the test. */
    static final class TermExtractorFactory {
        private final org.lawfirm.dsse.zh.TermExtractor extractor =
                org.lawfirm.dsse.zh.TermExtractor.createDefault();

        org.lawfirm.dsse.zh.TermExtractor extractor() {
            return extractor;
        }
    }
}
