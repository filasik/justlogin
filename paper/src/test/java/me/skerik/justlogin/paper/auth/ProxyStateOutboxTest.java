package me.skerik.justlogin.paper.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.UUID;
import me.skerik.justlogin.core.crypto.ProxyTokenSigner.MessageType;
import org.junit.jupiter.api.Test;

class ProxyStateOutboxTest {

    private final UUID alice = UUID.randomUUID();
    private final UUID bob = UUID.randomUUID();

    @Test
    void sendsImmediatelyWhenChannelRegistered() {
        ProxyStateOutbox outbox = new ProxyStateOutbox();
        ProxyStateOutbox.Notice notice = outbox.offer(alice, MessageType.BACKEND_AUTH_OK, 7L, true);
        assertNotNull(notice);
        assertEquals(MessageType.BACKEND_AUTH_OK, notice.type());
        assertEquals(7L, notice.accountId());
        assertNull(outbox.take(alice));
    }

    @Test
    void parksUntilChannelRegisteredThenReleasesOnce() {
        ProxyStateOutbox outbox = new ProxyStateOutbox();
        assertNull(outbox.offer(alice, MessageType.BACKEND_AUTH_OK, 7L, false));
        ProxyStateOutbox.Notice notice = outbox.take(alice);
        assertNotNull(notice);
        assertEquals(MessageType.BACKEND_AUTH_OK, notice.type());
        assertNull(outbox.take(alice), "a parked notice is released only once");
    }

    @Test
    void latestStateWins() {
        ProxyStateOutbox outbox = new ProxyStateOutbox();
        outbox.offer(alice, MessageType.BACKEND_AUTH_OK, 7L, false);
        outbox.offer(alice, MessageType.LOGOUT, 7L, false);
        ProxyStateOutbox.Notice notice = outbox.take(alice);
        assertNotNull(notice);
        assertEquals(MessageType.LOGOUT, notice.type(), "a later LOGOUT must not be overtaken by a stale AUTH_OK");
    }

    @Test
    void directSendDiscardsOlderParkedState() {
        ProxyStateOutbox outbox = new ProxyStateOutbox();
        outbox.offer(alice, MessageType.BACKEND_AUTH_OK, 7L, false);
        assertNotNull(outbox.offer(alice, MessageType.LOGOUT, 7L, true));
        assertNull(outbox.take(alice), "the parked AUTH_OK must not be replayed after a newer state was sent");
    }

    @Test
    void playersAreIsolatedAndClearedOnQuit() {
        ProxyStateOutbox outbox = new ProxyStateOutbox();
        outbox.offer(alice, MessageType.BACKEND_AUTH_OK, 1L, false);
        outbox.offer(bob, MessageType.BACKEND_AUTH_OK, 2L, false);
        outbox.clear(alice);
        assertNull(outbox.take(alice));
        ProxyStateOutbox.Notice bobs = outbox.take(bob);
        assertNotNull(bobs);
        assertEquals(2L, bobs.accountId());
        assertEquals(0, outbox.size());
    }
}
