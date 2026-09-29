package dev.fuzegate.domain.budget;

import dev.fuzegate.domain.adapter.AdapterSupport;
import java.time.Duration;
import java.util.OptionalLong;

/**
 * The published spend and overshoot bound (ADR-0011, source plan section 10). FuzeGate never
 * promises zero overshoot in general; it derives the bound from the provider's behaviour, the
 * outstanding reservations and the metering delay, and denies an operation for which no bound can
 * be derived.
 *
 * <p>The ledger itself cannot exceed a limit: the database refuses any reservation that would make
 * reserved + consumed exceed it, whatever the concurrency. Provider-side spend can exceed the
 * ledger only through what the ledger cannot see:
 *
 * <ul>
 *   <li>a charge after a provider answer that was treated as "no effect" (bounded only if the
 *       provider guarantees that a refusal means no effect);
 *   <li>a cost reported after the effect (metering delay), during which in-flight calls keep
 *       running (bounded by the in-flight cap times the per-call maximum).
 * </ul>
 */
public final class OvershootBound {

  private OvershootBound() {}

  /**
   * Maximum provider-side spend beyond a limit, in minor units, for one operation; empty when no
   * safe bound exists (the operation is then denied).
   *
   * @param support the adapter's support declaration
   * @param cost the adapter's cost declaration
   * @param inFlightCap concurrent reservations allowed on the limited account
   */
  public static OptionalLong beyondLimit(
      AdapterSupport support, CostDeclaration cost, long inFlightCap) {
    if (inFlightCap < 0) {
      throw new IllegalArgumentException("in-flight cap is not negative");
    }
    return switch (cost.basis()) {
      case NO_COST -> OptionalLong.of(0);
      // Reserved = cost, known synchronously; a refusal provably moved nothing.
      case EXACT_REQUESTED_AMOUNT ->
          support.rejectionMeansNoEffect() && cost.meteringDelay().isZero()
              ? OptionalLong.of(0)
              : OptionalLong.empty();
      case METERED_UNBOUNDED -> OptionalLong.empty();
    };
  }

  /**
   * Largest spend a limit can admit within any interval of length {@code span}: the limit itself
   * for a cumulative limit; for a daily limit, one full limit per UTC day the interval touches (so
   * up to twice the limit in a rolling 24 hours that crosses midnight).
   */
  public static long withinSpan(long limit, BudgetPeriod period, Duration span) {
    if (limit < 0 || span.isNegative()) {
      throw new IllegalArgumentException("limit and span are not negative");
    }
    if (period == BudgetPeriod.CUMULATIVE) {
      return limit;
    }
    long days = Math.ceilDiv(span.toSeconds(), Duration.ofDays(1).toSeconds());
    return Math.multiplyExact(limit, Math.addExact(days, 1));
  }
}
