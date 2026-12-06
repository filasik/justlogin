package me.skerik.justlogin.core.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import me.skerik.justlogin.core.model.CoreSettings;
import org.junit.jupiter.api.Test;

class LoginRateLimiterReservationTest {

    private static int freeSlots(LoginRateLimiter rl, String name, String ip, CoreSettings s) {
        List<LoginRateLimiter.Reservation> taken = new ArrayList<>();
        while (true) {
            LoginRateLimiter.Reservation r = rl.reserve(name, ip, s);
            if (!r.allowed()) break;
            taken.add(r);
        }
        taken.forEach(LoginRateLimiter.Reservation::release);
        return taken.size();
    }

    @Test
    void reservationSettlesExactlyOnce() {
        AtomicLong now = new AtomicLong(1_000_000L);
        LoginRateLimiter rl = new LoginRateLimiter(now::get);
        CoreSettings s = CoreSettings.defaults();
        int max = s.maxLoginAttemptsPerAccountIp();

        LoginRateLimiter.Reservation held = rl.reserve("steve", "ip", s);
        assertTrue(held.allowed());
        assertEquals(max - 1, freeSlots(rl, "steve", "ip", s));

        // Releasing another reservation many times must never free the slot that `held` still owns.
        LoginRateLimiter.Reservation other = rl.reserve("steve", "ip", s);
        other.failure();
        other.release();
        other.release();
        other.success();
        assertTrue(other.isSettled());
        // One failure recorded + one held slot.
        assertEquals(max - 2, freeSlots(rl, "steve", "ip", s));

        held.release();
        held.release();
        assertEquals(max - 1, freeSlots(rl, "steve", "ip", s));
    }

    @Test
    void successKeepsConcurrentReservationsCounted() {
        AtomicLong now = new AtomicLong(1_000_000L);
        LoginRateLimiter rl = new LoginRateLimiter(now::get);
        CoreSettings s = CoreSettings.defaults();
        int max = s.maxLoginAttemptsPerAccountIp();

        LoginRateLimiter.Reservation a = rl.reserve("steve", "ip", s);
        LoginRateLimiter.Reservation b = rl.reserve("steve", "ip", s);
        a.success();
        // `b` is still in flight, so only max - 1 slots may be free (previously the bucket was dropped on success).
        assertEquals(max - 1, freeSlots(rl, "steve", "ip", s));
        b.release();
        assertEquals(max, freeSlots(rl, "steve", "ip", s));
    }

    @Test
    void deniedAndUnlimitedReservationsAreNoOps() {
        AtomicLong now = new AtomicLong(1_000_000L);
        LoginRateLimiter rl = new LoginRateLimiter(now::get);
        CoreSettings s = CoreSettings.defaults();
        for (int i = 0; i < s.maxLoginAttemptsPerAccountIp(); i++) {
            rl.recordFailure("steve", "ip", s);
        }
        LoginRateLimiter.Reservation denied = rl.reserve("steve", "ip", s);
        assertFalse(denied.allowed());
        assertTrue(denied.isSettled());
        assertFalse(denied.failure());

        LoginRateLimiter.Reservation unlimited = LoginRateLimiter.Reservation.unlimited();
        assertTrue(unlimited.allowed());
        assertFalse(unlimited.failure());
        unlimited.release();
    }

    @Test
    void prunedBucketIsNotReusedByLateReservation() {
        AtomicLong now = new AtomicLong(1_000_000L);
        LoginRateLimiter rl = new LoginRateLimiter(now::get);
        CoreSettings s = CoreSettings.defaults();
        rl.reserve("steve", "ip", s).release();
        now.addAndGet(10_000_000L);
        rl.pruneExpired(1L);
        LoginRateLimiter.Reservation r = rl.reserve("steve", "ip", s);
        assertTrue(r.allowed());
        assertEquals(s.maxLoginAttemptsPerAccountIp() - 1, freeSlots(rl, "steve", "ip", s));
        r.release();
    }
}
