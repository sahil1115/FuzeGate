package dev.fuzegate.platform.capacity;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 17 capacity primitives (ADR-0023): bounded partitions, circuits and effect-safe retries.
 */
class CapacityControlsTest {

  /** A clock moved by the test. */
  static final class Moving extends Clock {
    final AtomicReference<Instant> now =
        new AtomicReference<>(Instant.parse("2026-09-29T00:00:00Z"));

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now.get();
    }
  }

  /**
   * At most N inside, at most W waiting for at most the wait bound; the rest refused at once. A
   * released permit is reusable, and closing a permit twice releases once.
   */
  @Test
  @Tag("AT-OPS-05")
  void aPartitionBoundsWorkInFlightAndWaitingAndRefusesTheRest() throws Exception {
    Bulkhead b = new Bulkhead("agent", 2, 1, Duration.ofMillis(300));
    Bulkhead.Permit p1 = b.tryEnter().orElseThrow();
    Bulkhead.Permit p2 = b.tryEnter().orElseThrow();
    assertThat(b.inFlight()).isEqualTo(2);

    ExecutorService pool = Executors.newFixedThreadPool(2);
    try {
      CountDownLatch waiting = new CountDownLatch(1);
      Future<Optional<Bulkhead.Permit>> waiter =
          pool.submit(
              () -> {
                waiting.countDown();
                return b.tryEnter();
              });
      waiting.await();
      Thread.sleep(50);
      long t0 = System.nanoTime();
      assertThat(b.tryEnter()).as("the one waiting slot is taken: refused at once").isEmpty();
      assertThat(Duration.ofNanos(System.nanoTime() - t0)).isLessThan(Duration.ofMillis(200));
      p1.close();
      p1.close();
      Optional<Bulkhead.Permit> got = waiter.get(2, TimeUnit.SECONDS);
      assertThat(got).as("a waiter gets the released slot").isPresent();
      assertThat(b.inFlight()).isEqualTo(2);

      t0 = System.nanoTime();
      Future<Optional<Bulkhead.Permit>> late = pool.submit(b::tryEnter);
      assertThat(late.get(2, TimeUnit.SECONDS)).as("no slot within the wait bound").isEmpty();
      assertThat(Duration.ofNanos(System.nanoTime() - t0))
          .isGreaterThanOrEqualTo(Duration.ofMillis(250));
      got.get().close();
      p2.close();
      assertThat(b.inFlight()).isZero();
      assertThat(b.rejectedCount()).isEqualTo(2);
    } finally {
      pool.shutdownNow();
    }
  }

  /**
   * CLOSED passes; N consecutive failures OPEN it and calls are refused without being made; after
   * the open period one probe is let through (a second concurrent probe is refused); a failed probe
   * reopens, a successful one closes.
   */
  @Test
  @Tag("AT-OPS-06")
  void aCircuitOpensRefusesProbesOnceAndClosesOnlyOnSuccess() {
    Moving clock = new Moving();
    CircuitBreaker c = new CircuitBreaker("executor", 3, Duration.ofSeconds(10), clock);
    for (int i = 0; i < 2; i++) {
      assertThat(c.tryAcquire()).isTrue();
      c.onFailure();
    }
    assertThat(c.tryAcquire()).isTrue();
    c.onSuccess();
    for (int i = 0; i < 3; i++) {
      assertThat(c.tryAcquire()).isTrue();
      c.onFailure();
    }
    assertThat(c.state()).isEqualTo(CircuitBreaker.State.OPEN);
    assertThat(c.tryAcquire()).isFalse();
    clock.now.set(clock.now.get().plusSeconds(11));
    assertThat(c.tryAcquire()).as("one probe").isTrue();
    assertThat(c.tryAcquire()).as("no second probe while one is out").isFalse();
    c.onFailure();
    assertThat(c.state()).isEqualTo(CircuitBreaker.State.OPEN);
    assertThat(c.tryAcquire()).isFalse();
    clock.now.set(clock.now.get().plusSeconds(11));
    assertThat(c.tryAcquire()).isTrue();
    c.onSuccess();
    assertThat(c.state()).isEqualTo(CircuitBreaker.State.CLOSED);
    assertThat(c.refusedCount()).isEqualTo(3);
  }

  /** A read is retried while its failure is transient, up to the bound, and never beyond. */
  @Test
  @Tag("AT-OPS-07")
  void readsAreRetriedOnlyWhileTransientAndOnlyUpToTheBound() {
    SafeRetry retry = new SafeRetry(3, Duration.ofMillis(1), d -> {});
    AtomicInteger calls = new AtomicInteger();
    String answer =
        retry.call(
            SafeRetry.Kind.READ, () -> calls.incrementAndGet() < 3 ? "DOWN" : "OK", "DOWN"::equals);
    assertThat(answer).isEqualTo("OK");
    assertThat(calls.get()).isEqualTo(3);

    calls.set(0);
    assertThat(retry.call(SafeRetry.Kind.READ, () -> "DOWN" + calls.incrementAndGet(), a -> true))
        .isEqualTo("DOWN3");
    assertThat(calls.get()).as("bounded").isEqualTo(3);

    calls.set(0);
    assertThat(
            retry.call(SafeRetry.Kind.READ, () -> "REFUSED" + calls.incrementAndGet(), a -> false))
        .as("a final answer is not retried")
        .isEqualTo("REFUSED1");
  }

  /** An effect is asked exactly once, whatever the policy and whatever the answer. */
  @Test
  @Tag("AT-OPS-07")
  @Tag("INV-08")
  void effectsAreNeverRetried() {
    SafeRetry retry = new SafeRetry(5, Duration.ZERO, d -> {});
    AtomicInteger calls = new AtomicInteger();
    assertThat(retry.call(SafeRetry.Kind.EFFECT, () -> "LOST" + calls.incrementAndGet(), a -> true))
        .isEqualTo("LOST1");
    assertThat(calls.get()).isEqualTo(1);
  }
}
