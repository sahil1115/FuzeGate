package dev.fuzegate.platform.capacity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * A consecutive-failure circuit breaker for calls to a trusted dependency (Phase 17, ADR-0023).
 * CLOSED passes calls; {@code failureThreshold} consecutive failures OPEN it for {@code openFor},
 * during which every call is refused without being made (the caller fails closed: unavailable,
 * never "assumed fine"); then one probe is let through (HALF_OPEN) and its result closes or reopens
 * the circuit. It only decides whether a call is attempted: it never retries and never turns an
 * uncertain effect into a known one.
 */
public final class CircuitBreaker {

  /** Circuit state. */
  public enum State {
    CLOSED,
    OPEN,
    HALF_OPEN
  }

  private final String name;
  private final int failureThreshold;
  private final Duration openFor;
  private final Clock clock;

  private State state = State.CLOSED;
  private int consecutiveFailures;
  private Instant openedAt = Instant.EPOCH;
  private boolean probeInFlight;
  private long refused;

  public CircuitBreaker(String name, int failureThreshold, Duration openFor, Clock clock) {
    if (!Objects.requireNonNull(name, "name").matches("[a-z][a-z0-9_]{0,31}")) {
      throw new IllegalArgumentException("circuit name");
    }
    if (failureThreshold < 1 || openFor.isNegative() || openFor.isZero()) {
      throw new IllegalArgumentException("circuit limits must be positive");
    }
    this.name = name;
    this.failureThreshold = failureThreshold;
    this.openFor = openFor;
    this.clock = clock;
  }

  /** Whether a call may be attempted now. A true answer must be followed by one report. */
  public synchronized boolean tryAcquire() {
    if (state == State.OPEN) {
      if (clock.instant().isBefore(openedAt.plus(openFor))) {
        refused++;
        return false;
      }
      state = State.HALF_OPEN;
      probeInFlight = false;
    }
    if (state == State.HALF_OPEN) {
      if (probeInFlight) {
        refused++;
        return false;
      }
      probeInFlight = true;
    }
    return true;
  }

  /** The attempted call reached the dependency and it answered. */
  public synchronized void onSuccess() {
    consecutiveFailures = 0;
    probeInFlight = false;
    state = State.CLOSED;
  }

  /** The attempted call could not reach the dependency or it did not answer. */
  public synchronized void onFailure() {
    probeInFlight = false;
    consecutiveFailures++;
    if (state == State.HALF_OPEN || consecutiveFailures >= failureThreshold) {
      state = State.OPEN;
      openedAt = clock.instant();
    }
  }

  public synchronized State state() {
    if (state == State.OPEN && !clock.instant().isBefore(openedAt.plus(openFor))) {
      return State.HALF_OPEN;
    }
    return state;
  }

  public synchronized long refusedCount() {
    return refused;
  }

  public String name() {
    return name;
  }
}
