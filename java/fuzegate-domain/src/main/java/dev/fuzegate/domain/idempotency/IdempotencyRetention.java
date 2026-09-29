package dev.fuzegate.domain.idempotency;

import java.time.Duration;
import java.time.Instant;

/**
 * Bounded retention of idempotency records, derived from the provider's declared key-retention
 * (retry) window (ADR-0010).
 *
 * <ul>
 *   <li>A request may be (re)sent with the stored downstream key only before the provider window
 *       minus a safety margin closes: after that the provider may have forgotten the key and a
 *       resend could create a second effect. An uncertain outcome is then reconciled by lookup,
 *       never by resending and never with a fresh key.
 *   <li>The record is kept for at least the caller deduplication window and the provider window
 *       plus a margin, and never longer than {@link #MAX_RETENTION}. It may be purged only after
 *       that and only when the action's outcome is certain (enforced by the database).
 * </ul>
 *
 * @param providerWindow how long the provider guarantees to remember a key (2 h to 30 days)
 */
public record IdempotencyRetention(Duration providerWindow) {

  public static final Duration CALLER_WINDOW = Duration.ofHours(24);
  public static final Duration RESEND_MARGIN = Duration.ofHours(1);
  public static final Duration RETENTION_MARGIN = Duration.ofDays(1);
  public static final Duration MAX_RETENTION = Duration.ofDays(35);

  public IdempotencyRetention {
    if (providerWindow == null
        || providerWindow.compareTo(Duration.ofHours(2)) < 0
        || providerWindow.compareTo(Duration.ofDays(30)) > 0) {
      throw new IllegalArgumentException("provider key window must be 2 hours to 30 days");
    }
  }

  /** How long after creation a request may still be sent with the stored key. */
  public Duration resendWindow() {
    return providerWindow.minus(RESEND_MARGIN);
  }

  /** How long the record is retained after creation. */
  public Duration retention() {
    Duration longest = providerWindow.compareTo(CALLER_WINDOW) > 0 ? providerWindow : CALLER_WINDOW;
    Duration retention = longest.plus(RETENTION_MARGIN);
    return retention.compareTo(MAX_RETENTION) > 0 ? MAX_RETENTION : retention;
  }

  public boolean resendAllowed(Instant createdAt, Instant now) {
    return now.isBefore(createdAt.plus(resendWindow()));
  }
}
