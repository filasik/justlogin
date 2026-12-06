package me.skerik.justlogin.core.security;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;
import me.skerik.justlogin.core.model.CoreSettings;
import org.jspecify.annotations.Nullable;

/**
 * Throttling and temporary lockouts keyed by {@code (nameLower, ipHash)} and separately by {@code ipHash}
 * (threat model #5, #6, #7: never locks an account globally across all IPs, preventing username DoS).
 */
public final class LoginRateLimiter {

    public record Decision(boolean allowed, long retryAfterMillis) {
        public static final Decision ALLOW = new Decision(true, 0);

        public long retryAfterSeconds() {
            return Math.max(1L, (retryAfterMillis + 999L) / 1000L);
        }
    }

    /**
     * One reserved attempt slot from {@link #reserve}. Exactly one of {@link #success()}, {@link #failure()} or
     * {@link #release()} takes effect; later calls are no-ops. Callers settle the outcome where it is known and
     * call {@link #release()} unconditionally when the whole operation completes (including exceptional
     * completion), so a slot can neither leak nor be released twice.
     */
    public static final class Reservation {
        private static final Reservation UNLIMITED = new Reservation(null, "", "", null, Decision.ALLOW);

        private final @Nullable LoginRateLimiter limiter;
        private final String nameLower;
        private final String ipHash;
        private final @Nullable CoreSettings settings;
        private final Decision decision;
        private final AtomicBoolean settled;

        private Reservation(
                @Nullable LoginRateLimiter limiter, String nameLower, String ipHash,
                @Nullable CoreSettings settings, Decision decision) {
            this.limiter = limiter;
            this.nameLower = nameLower;
            this.ipHash = ipHash;
            this.settings = settings;
            this.decision = decision;
            this.settled = new AtomicBoolean(limiter == null || !decision.allowed());
        }

        /** A reservation that is not rate limited at all (e.g. admin actions); every settle call is a no-op. */
        public static Reservation unlimited() {
            return UNLIMITED;
        }

        public boolean allowed() {
            return decision.allowed();
        }

        public long retryAfterSeconds() {
            return decision.retryAfterSeconds();
        }

        public Decision decision() {
            return decision;
        }

        /** Records a successful attempt and frees the slot. */
        public void success() {
            if (limiter != null && settled.compareAndSet(false, true)) {
                limiter.recordSuccess(nameLower, ipHash);
            }
        }

        /** Records a failed attempt and frees the slot; returns true if this failure triggered a lockout. */
        public boolean failure() {
            if (limiter != null && settings != null && settled.compareAndSet(false, true)) {
                return limiter.recordFailure(nameLower, ipHash, settings);
            }
            return false;
        }

        /** Frees the slot without counting the attempt (no-op once settled). */
        public void release() {
            if (limiter != null && settled.compareAndSet(false, true)) {
                limiter.releaseInFlight(nameLower, ipHash);
            }
        }

        public boolean isSettled() {
            return settled.get();
        }
    }

    private static final class Bucket {
        int failures;
        int inFlight;
        long blockedUntil;
        long lastFailureAt;
        /** Set under the bucket's lock when it is removed from its map; holders must re-fetch the live bucket. */
        boolean removed;
    }

    private final Map<String, Bucket> accountIpBuckets = new ConcurrentHashMap<>();
    private final Map<String, Bucket> ipBuckets = new ConcurrentHashMap<>();
    private final LongSupplier clock;

    public LoginRateLimiter(LongSupplier clock) {
        this.clock = clock;
    }

    public Decision check(String nameLower, String ipHash, CoreSettings settings) {
        long now = clock.getAsLong();
        Decision ipDecision = checkBucket(ipBuckets.get(ipHash), now);
        Decision acctDecision = checkBucket(accountIpBuckets.get(pairKey(nameLower, ipHash)), now);
        if (ipDecision.allowed()) return acctDecision;
        if (acctDecision.allowed()) return ipDecision;
        return acctDecision.retryAfterMillis() >= ipDecision.retryAfterMillis() ? acctDecision : ipDecision;
    }

    /**
     * Atomically checks and reserves an in-flight attempt slot BEFORE hashing (P0-4), preventing concurrent
     * requests from bypassing {@code maxLoginAttemptsPerAccountIp} or {@code maxLoginAttemptsPerIp}.
     * Prefer {@link #reserve}, whose {@link Reservation} cannot leak or double-release the slot.
     */
    public Decision tryAcquire(String nameLower, String ipHash, CoreSettings settings) {
        long now = clock.getAsLong();
        long acctLockoutMs = settings.lockoutSeconds() * 1000L;
        long ipLockoutMs = settings.lockoutSeconds() * 2000L;
        String acctKey = pairKey(nameLower, ipHash);
        while (true) {
            Bucket acctB = accountIpBuckets.computeIfAbsent(acctKey, k -> new Bucket());
            Bucket ipB = ipBuckets.computeIfAbsent(ipHash, k -> new Bucket());

            synchronized (ipB) {
                if (ipB.removed) continue;
                resetIfWindowExpired(ipB, now, ipLockoutMs);
                if (ipB.blockedUntil > now) {
                    return new Decision(false, ipB.blockedUntil - now);
                }
                if (ipB.failures + ipB.inFlight >= settings.maxLoginAttemptsPerIp()) {
                    return new Decision(false, Math.max(1000L, ipLockoutMs));
                }
                synchronized (acctB) {
                    if (acctB.removed) continue;
                    resetIfWindowExpired(acctB, now, acctLockoutMs);
                    if (acctB.blockedUntil > now) {
                        return new Decision(false, acctB.blockedUntil - now);
                    }
                    if (acctB.failures + acctB.inFlight >= settings.maxLoginAttemptsPerAccountIp()) {
                        return new Decision(false, Math.max(1000L, acctLockoutMs));
                    }
                    acctB.inFlight++;
                    ipB.inFlight++;
                    return Decision.ALLOW;
                }
            }
        }
    }

    /** Like {@link #tryAcquire} but returns a settle-once {@link Reservation} (denied reservations are pre-settled). */
    public Reservation reserve(String nameLower, String ipHash, CoreSettings settings) {
        return new Reservation(this, nameLower, ipHash, settings, tryAcquire(nameLower, ipHash, settings));
    }

    public void releaseInFlight(String nameLower, String ipHash) {
        Bucket acctB = accountIpBuckets.get(pairKey(nameLower, ipHash));
        if (acctB != null) {
            synchronized (acctB) {
                if (acctB.inFlight > 0) acctB.inFlight--;
            }
        }
        Bucket ipB = ipBuckets.get(ipHash);
        if (ipB != null) {
            synchronized (ipB) {
                if (ipB.inFlight > 0) ipB.inFlight--;
            }
        }
    }

    public boolean recordFailure(String nameLower, String ipHash, CoreSettings settings) {
        long now = clock.getAsLong();
        String acctKey = pairKey(nameLower, ipHash);
        boolean acctLocked = updateBucket(accountIpBuckets, acctKey,
                now, settings.maxLoginAttemptsPerAccountIp(), 3,
                settings.baseBackoffMillis(), settings.lockoutSeconds() * 1000L);
        int ipMax = settings.maxLoginAttemptsPerIp();
        boolean ipLocked = updateBucket(ipBuckets, ipHash,
                now, ipMax, ipMax,
                settings.baseBackoffMillis(), settings.lockoutSeconds() * 2000L);
        return acctLocked || ipLocked;
    }

    public void recordSuccess(String nameLower, String ipHash) {
        String acctKey = pairKey(nameLower, ipHash);
        Bucket acctB = accountIpBuckets.get(acctKey);
        if (acctB != null) {
            synchronized (acctB) {
                if (acctB.inFlight > 0) acctB.inFlight--;
                acctB.failures = 0;
                acctB.blockedUntil = 0;
                // Keep the bucket while other attempts still hold a slot in it, so their reservations stay counted.
                if (acctB.inFlight == 0 && !acctB.removed) {
                    acctB.removed = true;
                    accountIpBuckets.remove(acctKey, acctB);
                }
            }
        }
        Bucket ipB = ipBuckets.get(ipHash);
        if (ipB != null) {
            synchronized (ipB) {
                if (ipB.inFlight > 0) ipB.inFlight--;
            }
        }
    }

    public void pruneExpired(long maxIdleMillis) {
        long now = clock.getAsLong();
        pruneMap(accountIpBuckets, now, maxIdleMillis);
        pruneMap(ipBuckets, now, maxIdleMillis);
    }

    private static Decision checkBucket(Bucket b, long now) {
        if (b == null) return Decision.ALLOW;
        synchronized (b) {
            if (b.blockedUntil > now) {
                return new Decision(false, b.blockedUntil - now);
            }
            return Decision.ALLOW;
        }
    }

    private static void resetIfWindowExpired(Bucket b, long now, long lockoutMs) {
        if (b.inFlight == 0 && b.lastFailureAt > 0 && now - b.lastFailureAt > Math.max(lockoutMs, 300_000L)) {
            b.failures = 0;
            b.blockedUntil = 0;
        }
    }

    private static boolean updateBucket(
            Map<String, Bucket> map, String key, long now,
            int maxAttempts, int backoffThreshold, long baseBackoffMs, long lockoutMs) {
        while (true) {
            Bucket b = map.computeIfAbsent(key, k -> new Bucket());
            synchronized (b) {
                if (b.removed) continue;
                if (b.inFlight > 0) b.inFlight--;
                resetIfWindowExpired(b, now, lockoutMs);
                b.failures++;
                b.lastFailureAt = now;
                if (b.failures >= maxAttempts) {
                    b.blockedUntil = now + lockoutMs;
                    b.failures = 0;
                    return true;
                } else if (b.failures >= backoffThreshold && baseBackoffMs > 0) {
                    long delay = Math.min(lockoutMs, baseBackoffMs << Math.min(6, b.failures - backoffThreshold));
                    b.blockedUntil = Math.max(b.blockedUntil, now + delay);
                }
                return false;
            }
        }
    }

    private static void pruneMap(Map<String, Bucket> map, long now, long maxIdleMs) {
        Iterator<Map.Entry<String, Bucket>> it = map.entrySet().iterator();
        while (it.hasNext()) {
            Bucket b = it.next().getValue();
            synchronized (b) {
                if (b.inFlight == 0 && b.blockedUntil <= now && now - b.lastFailureAt > maxIdleMs) {
                    b.removed = true;
                    it.remove();
                }
            }
        }
    }

    private static String pairKey(String nameLower, String ipHash) {
        return nameLower + "|" + ipHash;
    }
}
