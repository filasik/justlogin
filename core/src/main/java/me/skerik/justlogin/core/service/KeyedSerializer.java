package me.skerik.justlogin.core.service;

import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * Runs asynchronous tasks one at a time per key without blocking any thread: a task for a key starts only after
 * the previous task for the same key has completed (successfully or not). Tasks for different keys run freely.
 * Used to make check-then-insert sequences (e.g. max-accounts-per-ip) atomic per key.
 */
final class KeyedSerializer {

    private final Map<String, CompletableFuture<Void>> tails = new ConcurrentHashMap<>();

    <T> CompletableFuture<T> run(String key, Supplier<CompletableFuture<T>> task) {
        CompletableFuture<Void> done = new CompletableFuture<>();
        CompletableFuture<Void> previous = tails.put(key, done);
        CompletableFuture<Void> start = previous == null ? CompletableFuture.completedFuture(null) : previous;
        CompletableFuture<T> result = new CompletableFuture<>();
        start.whenComplete((ignored, ignoredEx) -> {
            CompletableFuture<T> running;
            try {
                running = task.get();
            } catch (RuntimeException e) {
                running = CompletableFuture.failedFuture(e);
            }
            running.whenComplete((value, ex) -> {
                tails.remove(key, done);
                done.complete(null);
                if (ex != null) {
                    result.completeExceptionally(ex);
                } else {
                    result.complete(value);
                }
            });
        });
        return result;
    }

    /** Number of keys with a running or queued task (for tests). */
    int activeKeys() {
        return tails.size();
    }
}
