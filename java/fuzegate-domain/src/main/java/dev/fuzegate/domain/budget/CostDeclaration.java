package dev.fuzegate.domain.budget;

import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Operation;
import java.time.Duration;

/**
 * How an adapter's protected system charges for one operation, reviewed with the adapter code
 * (ADR-0011). Together with {@link dev.fuzegate.domain.adapter.AdapterSupport} it decides whether a
 * safe upper bound on cost exists; without one the operation is denied.
 *
 * @param adapter adapter id
 * @param operation operation
 * @param basis how the cost is determined
 * @param meteringDelay how late the provider reports actual cost (zero when synchronous and exact)
 */
public record CostDeclaration(
    AdapterId adapter, Operation operation, CostBasis basis, Duration meteringDelay) {

  /** Cost basis. */
  public enum CostBasis {
    /** The operation spends nothing (reads). */
    NO_COST,
    /**
     * The provider moves exactly the requested amount, synchronously, and the adapter verifies the
     * receipt amount: the reserved amount is the cost.
     */
    EXACT_REQUESTED_AMOUNT,
    /** The cost is metered later and not bounded per call: no safe bound, always denied. */
    METERED_UNBOUNDED
  }

  public CostDeclaration {
    Checks.present(adapter, "adapter_id");
    Checks.present(operation, "operation");
    Checks.present(basis, "basis");
    Checks.present(meteringDelay, "metering_delay");
    Checks.rule(!meteringDelay.isNegative(), "metering_delay", "not negative");
    Checks.rule(
        basis != CostBasis.EXACT_REQUESTED_AMOUNT || meteringDelay.isZero(),
        "metering_delay",
        "an exact synchronous cost has no metering delay");
  }
}
