package dev.fuzegate.platform.capacity;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.LongAdder;

/**
 * A bounded capacity partition (Phase 17, ADR-0023): at most {@code maxConcurrent} callers inside,
 * at most {@code maxWaiting} more waiting, each for at most {@code maxWait}. Anything beyond is
 * refused at once: the caller answers "unavailable" and does nothing, so saturation never queues
 * without bound and never turns into partial work. Each service holds one partition per traffic
 * class; the agent class is never shared with administrative, evidence or revocation work, and the
 * independent kill path lives in its own process with its own database capacity.
 */
public final class Bulkhead {

  private final String name;
  private final int maxConcurrent;
  private final int maxWaiting;
  private final Duration maxWait;
  private final Semaphore permits;
  private final AtomicInteger waiting = new AtomicInteger();
  private final LongAdder rejected = new LongAdder();
  private final LongAdder admitted = new LongAdder();

  public Bulkhead(String name, int maxConcurrent, int maxWaiting, Duration maxWait) {
    if (!Objects.requireNonNull(name, "name").matches("[a-z][a-z0-9_]{0,31}")) {
      throw new IllegalArgumentException("bulkhead name");
    }
    if (maxConcurrent < 1 || maxWaiting < 0 || maxWait.isNegative()) {
      throw new IllegalArgumentException("bulkhead limits must be positive");
    }
    this.name = name;
    this.maxConcurrent = maxConcurrent;
    this.maxWaiting = maxWaiting;
    this.maxWait = maxWait;
    this.permits = new Semaphore(maxConcurrent, true);
  }

  /** One admission; release it with {@link Permit#close()} (idempotent). */
  public static final class Permit implements AutoCloseable {
    private final Semaphore permits;
    private final AtomicBoolean released = new AtomicBoolean();

    private Permit(Semaphore permits) {
      this.permits = permits;
    }

    @Override
    public void close() {
      if (released.compareAndSet(false, true)) {
        permits.release();
      }
    }
  }

  /** A permit, or empty when the partition is saturated (refuse; do not queue further). */
  public Optional<Permit> tryEnter() {
    if (permits.tryAcquire()) {
      admitted.increment();
      return Optional.of(new Permit(permits));
    }
    if (maxWaiting == 0 || maxWait.isZero()) {
      rejected.increment();
      return Optional.empty();
    }
    if (waiting.incrementAndGet() > maxWaiting) {
      waiting.decrementAndGet();
      rejected.increment();
      return Optional.empty();
    }
    try {
      if (permits.tryAcquire(maxWait.toNanos(), TimeUnit.NANOSECONDS)) {
        admitted.increment();
        return Optional.of(new Permit(permits));
      }
      rejected.increment();
      return Optional.empty();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      rejected.increment();
      return Optional.empty();
    } finally {
      waiting.decrementAndGet();
    }
  }

  public String name() {
    return name;
  }

  public int maxConcurrent() {
    return maxConcurrent;
  }

  public int maxWaiting() {
    return maxWaiting;
  }

  public Duration maxWait() {
    return maxWait;
  }

  /** Callers currently inside. */
  public int inFlight() {
    return maxConcurrent - permits.availablePermits();
  }

  public long rejectedCount() {
    return rejected.sum();
  }

  public long admittedCount() {
    return admitted.sum();
  }
}
