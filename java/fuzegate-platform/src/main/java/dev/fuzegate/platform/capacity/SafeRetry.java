package dev.fuzegate.platform.capacity;

import java.time.Duration;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Bounded retries that cannot repeat an external effect (Phase 17, ADR-0023). Only a call declared
 * {@link Kind#READ} (resolution, lookup, status: no effect at the provider) is retried, at most
 * {@code maxAttempts} times, and only while its answer is a transient failure. A call declared
 * {@link Kind#EFFECT} is made exactly once, whatever the policy says: a lost or failed effect call
 * is the durable outbox's and the reconciler's business (it may have happened: UNKNOWN), never an
 * in-line resend. A retry never changes the question asked: the same request bytes, the same key.
 */
public final class SafeRetry {

  /** What a call does at the dependency. */
  public enum Kind {
    READ,
    EFFECT
  }

  /** Waits between attempts (replaced in tests). */
  @FunctionalInterface
  public interface Sleeper {
    void sleep(Duration duration) throws InterruptedException;
  }

  private final int maxAttempts;
  private final Duration backoff;
  private final Sleeper sleeper;

  public SafeRetry(int maxAttempts, Duration backoff, Sleeper sleeper) {
    if (maxAttempts < 1 || maxAttempts > 5 || backoff.isNegative()) {
      throw new IllegalArgumentException("1..5 attempts and a non-negative backoff");
    }
    this.maxAttempts = maxAttempts;
    this.backoff = backoff;
    this.sleeper = sleeper;
  }

  /** The default policy: three attempts of a read, 100 ms then 200 ms apart. */
  public static SafeRetry standard() {
    return new SafeRetry(3, Duration.ofMillis(100), d -> Thread.sleep(d.toMillis()));
  }

  public int maxAttempts() {
    return maxAttempts;
  }

  /**
   * Calls {@code call} once, or for a READ up to {@code maxAttempts} times while {@code transient}
   * holds for its answer. Returns the last answer.
   */
  public <T> T call(Kind kind, Supplier<T> call, Predicate<T> transientFailure) {
    int attempts = kind == Kind.EFFECT ? 1 : maxAttempts;
    T answer = call.get();
    for (int attempt = 2; attempt <= attempts && transientFailure.test(answer); attempt++) {
      try {
        sleeper.sleep(backoff.multipliedBy(attempt - 1L));
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return answer;
      }
      answer = call.get();
    }
    return answer;
  }
}
