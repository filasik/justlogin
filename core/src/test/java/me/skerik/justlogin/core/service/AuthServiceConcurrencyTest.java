package me.skerik.justlogin.core.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import me.skerik.justlogin.core.crypto.HashingExecutor;
import me.skerik.justlogin.core.crypto.ServerSecrets;
import me.skerik.justlogin.core.importer.AuthMeImporter;
import me.skerik.justlogin.core.model.CoreSettings;
import me.skerik.justlogin.core.model.SmtpConfig;
import me.skerik.justlogin.core.security.LoginRateLimiter;
import me.skerik.justlogin.core.storage.AccountStore;
import me.skerik.justlogin.core.storage.AuditStore;
import me.skerik.justlogin.core.storage.BackupCodeStore;
import me.skerik.justlogin.core.storage.Database;
import me.skerik.justlogin.core.storage.DbConfig;
import me.skerik.justlogin.core.storage.Migrations;
import me.skerik.justlogin.core.storage.SessionStore;
import org.junit.jupiter.api.Test;

/** Rate-limit slot accounting under database failures and check-then-insert races in registration (1.0.7). */
class AuthServiceConcurrencyTest {

    private static CoreSettings settings(boolean sessionsEnabled, int maxAccountsPerIp) {
        return new CoreSettings(
                Pattern.compile("^[a-zA-Z0-9_]{3,16}$"),
                8, 128, true, true,
                4096, 1, 1, 4, 32,
                5, 20, 500L, 60L,
                sessionsEnabled, 3600L, "JustLoginTest", 1, false, 300L,
                maxAccountsPerIp, 0
        );
    }

    private record Env(Database db, HashingExecutor hashing, LoginRateLimiter limiter, AuthService auth)
            implements AutoCloseable {
        @Override
        public void close() {
            hashing.close();
            db.close();
        }

        void renameTable(String from, String to) throws Exception {
            db.call(c -> {
                try (Statement st = c.createStatement()) {
                    st.execute("ALTER TABLE " + Migrations.table(from) + " RENAME TO " + Migrations.table(to));
                }
                return null;
            });
        }
    }

    private static Env env(CoreSettings s) throws Exception {
        AtomicLong now = new AtomicLong(1_700_000_000_000L);
        Database db = new Database(DbConfig.memory());
        Migrations.migrate(db);
        HashingExecutor hashing = new HashingExecutor(s.maxConcurrentHashes(), s.maxQueuedHashes());
        LoginRateLimiter limiter = new LoginRateLimiter(now::get);
        AuthService auth = new AuthService(new AccountStore(db), new SessionStore(db), new BackupCodeStore(db),
                new AuditStore(db), ServerSecrets.generateEphemeral(), hashing, limiter, () -> s, now::get);
        return new Env(db, hashing, limiter, auth);
    }

    private static int freeSlots(LoginRateLimiter rl, String name, String ipHash, CoreSettings s) {
        List<LoginRateLimiter.Reservation> taken = new ArrayList<>();
        while (true) {
            LoginRateLimiter.Reservation r = rl.reserve(name, ipHash, s);
            if (!r.allowed()) break;
            taken.add(r);
        }
        taken.forEach(LoginRateLimiter.Reservation::release);
        return taken.size();
    }

    @Test
    void databaseErrorsDoNotLeakRateLimitSlots() throws Exception {
        CoreSettings s = settings(false, 0);
        try (Env e = env(s)) {
            String ip = "10.0.0.5";
            String ipHash = e.auth().hashIp(ip);
            e.renameTable("accounts", "accounts_offline");
            // More failing calls than the per-account limit: before 1.0.7 each one leaked a slot until restart.
            for (int i = 0; i < s.maxLoginAttemptsPerAccountIp() + 2; i++) {
                assertThrows(CompletionException.class, () -> e.auth().changePassword(
                        "Steve", "OldPass#1234".toCharArray(), "NewPass#5678".toCharArray(), ip, "Steve", false).join());
                assertThrows(CompletionException.class, () -> e.auth().unregister(
                        "Steve", "OldPass#1234".toCharArray(), ip, "Steve").join());
                assertThrows(CompletionException.class, () -> e.auth().disableTotp("Steve", "123456", ip, "Steve").join());
                assertThrows(CompletionException.class, () -> e.auth().verifyTotp("Steve", "123456", ip).join());
                assertThrows(CompletionException.class, () -> e.auth().login(
                        "Steve", "OldPass#1234".toCharArray(), ip).join());
            }
            assertEquals(s.maxLoginAttemptsPerAccountIp(), freeSlots(e.limiter(), "steve", ipHash, s));
        }
    }

    @Test
    void failureAfterSettlementDoesNotFreeConcurrentSlots() throws Exception {
        CoreSettings s = settings(true, 0);
        try (Env e = env(s)) {
            String ip = "10.0.0.5";
            String ipHash = e.auth().hashIp(ip);
            assertEquals(AuthService.Status.SUCCESS, e.auth().register("Steve", AuthMeImporter.offlineUuid("Steve"),
                    "SecretPass#42".toCharArray(), ip, "Steve").join().status());

            // A concurrent attempt from the same player/IP is still in flight.
            LoginRateLimiter.Reservation held = e.limiter().reserve("steve", ipHash, s);
            assertTrue(held.allowed());

            // Password is correct (slot settled as success), then storing the session fails.
            e.renameTable("sessions", "sessions_offline");
            for (int i = 0; i < 3; i++) {
                assertThrows(CompletionException.class, () -> e.auth().login(
                        "Steve", "SecretPass#42".toCharArray(), ip).join());
            }
            // Before 1.0.7 the error path released again, freeing `held`'s slot as well.
            assertEquals(s.maxLoginAttemptsPerAccountIp() - 1, freeSlots(e.limiter(), "steve", ipHash, s));
            held.release();
            assertEquals(s.maxLoginAttemptsPerAccountIp(), freeSlots(e.limiter(), "steve", ipHash, s));
        }
    }

    @Test
    void concurrentRegistrationsCannotExceedMaxAccountsPerIp() throws Exception {
        CoreSettings s = settings(false, 2);
        try (Env e = env(s)) {
            CountDownLatch go = new CountDownLatch(1);
            List<CompletableFuture<AuthService.RegisterResult>> results = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                String name = "Bot" + i;
                results.add(CompletableFuture.supplyAsync(() -> {
                    try {
                        go.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    }
                    return e.auth().register(name, AuthMeImporter.offlineUuid(name),
                            ("Pass#word" + name).toCharArray(), "10.0.0.9", name).join();
                }));
            }
            go.countDown();
            Map<AuthService.Status, Long> byStatus = results.stream().map(CompletableFuture::join)
                    .collect(Collectors.groupingBy(AuthService.RegisterResult::status, Collectors.counting()));
            assertEquals(2L, byStatus.getOrDefault(AuthService.Status.SUCCESS, 0L), byStatus.toString());
            assertEquals(4L, byStatus.getOrDefault(AuthService.Status.TOO_MANY_ACCOUNTS_PER_IP, 0L), byStatus.toString());
            assertEquals(2, new AccountStore(e.db()).countByIpHash(e.auth().hashIp("10.0.0.9")).join());
        }
    }

    @Test
    void concurrentSameNameRegistrationReportsAlreadyRegistered() throws Exception {
        CoreSettings s = settings(false, 0);
        try (Env e = env(s)) {
            UUID uuid = AuthMeImporter.offlineUuid("Alex");
            CountDownLatch go = new CountDownLatch(1);
            List<CompletableFuture<AuthService.RegisterResult>> results = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                String ip = "10.0.1." + i;
                results.add(CompletableFuture.supplyAsync(() -> {
                    try {
                        go.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    }
                    return e.auth().register("Alex", uuid, "Pass#wordAlex".toCharArray(), ip, "Alex").join();
                }));
            }
            go.countDown();
            Map<AuthService.Status, Long> byStatus = results.stream().map(CompletableFuture::join)
                    .collect(Collectors.groupingBy(AuthService.RegisterResult::status, Collectors.counting()));
            assertEquals(1L, byStatus.getOrDefault(AuthService.Status.SUCCESS, 0L), byStatus.toString());
            assertEquals(3L, byStatus.getOrDefault(AuthService.Status.ALREADY_REGISTERED, 0L), byStatus.toString());
        }
    }

    @Test
    void busyHashingDoesNotBurnRecoveryCode() throws Exception {
        CoreSettings s = settings(false, 0);
        try (Env e = env(s); HashingExecutor busy = new HashingExecutor(1, 1)) {
            String ip = "10.0.0.5";
            assertEquals(AuthService.Status.SUCCESS, e.auth().register("Steve", AuthMeImporter.offlineUuid("Steve"),
                    "SecretPass#42".toCharArray(), ip, "Steve").join().status());
            List<String> sent = new java.util.concurrent.CopyOnWriteArrayList<>();
            SmtpConfig smtp = new SmtpConfig(true, "localhost", 25, SmtpConfig.Security.NONE, "", "",
                    "noreply@example.com", "JustLogin", 1000, 1000, 600, 60L, "TestMC");
            AccountStore accounts = new AccountStore(e.db());
            EmailRecoveryService recovery = new EmailRecoveryService(accounts, new SessionStore(e.db()),
                    new AuditStore(e.db()), ServerSecrets.generateEphemeral(), busy, e.limiter(),
                    (to, subject, body) -> {
                        sent.add(body);
                        return CompletableFuture.completedFuture(null);
                    },
                    () -> s, () -> smtp, System::currentTimeMillis);
            assertEquals(EmailRecoveryService.Status.SUCCESS,
                    recovery.setEmail("Steve", "steve@example.com", "Admin").join().status());
            assertEquals(EmailRecoveryService.Status.SUCCESS, recovery.requestRecovery("Steve", ip).join().status());
            String body = sent.getFirst();
            int idx = body.indexOf("recovery code: ") + "recovery code: ".length();
            String code = body.substring(idx, idx + 8);

            // Fill the single hashing thread and its one-slot queue.
            CountDownLatch gate = new CountDownLatch(1);
            CountDownLatch running = new CountDownLatch(1);
            CompletableFuture<Void> blocker = busy.submit(() -> {
                running.countDown();
                try {
                    gate.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
                return null;
            });
            assertTrue(running.await(2, TimeUnit.SECONDS));
            CompletableFuture<Void> queued = busy.submit(() -> null);

            assertEquals(EmailRecoveryService.Status.HASHING_BUSY,
                    recovery.completeRecovery("Steve", code, "Recovered#Pass1".toCharArray(), ip).join().status());
            assertTrue(accounts.findByNameLower("steve").join().orElseThrow().recoveryCodeHash() != null,
                    "a busy hashing queue must not consume the recovery code");

            gate.countDown();
            blocker.join();
            queued.join();
            assertEquals(EmailRecoveryService.Status.SUCCESS,
                    recovery.completeRecovery("Steve", code, "Recovered#Pass1".toCharArray(), ip).join().status());
            assertEquals(EmailRecoveryService.Status.INVALID_OR_EXPIRED_CODE,
                    recovery.completeRecovery("Steve", code, "Another#Pass22".toCharArray(), ip).join().status());
            assertEquals(AuthService.Status.SUCCESS,
                    e.auth().login("Steve", "Recovered#Pass1".toCharArray(), ip).join().status());
        }
    }

    @Test
    void keyedSerializerRunsTasksInOrderAndCleansUp() {
        KeyedSerializer serializer = new KeyedSerializer();
        List<Integer> order = java.util.Collections.synchronizedList(new ArrayList<>());
        CompletableFuture<Void> gate = new CompletableFuture<>();
        CompletableFuture<Integer> first = serializer.run("k", () -> gate.thenApply(v -> {
            order.add(1);
            return 1;
        }));
        CompletableFuture<Integer> failing = serializer.run("k", () -> {
            order.add(2);
            throw new IllegalStateException("boom");
        });
        CompletableFuture<Integer> third = serializer.run("k", () -> {
            order.add(3);
            return CompletableFuture.completedFuture(3);
        });
        CompletableFuture<Integer> other = serializer.run("other", () -> CompletableFuture.completedFuture(9));
        assertEquals(9, other.join());
        assertTrue(order.isEmpty(), "tasks for a busy key must wait");
        gate.complete(null);
        assertEquals(1, first.join());
        assertThrows(CompletionException.class, failing::join);
        assertEquals(3, third.join());
        assertEquals(List.of(1, 2, 3), order);
        assertEquals(0, serializer.activeKeys());
    }

}
