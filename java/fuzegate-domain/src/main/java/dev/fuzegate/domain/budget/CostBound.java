package dev.fuzegate.domain.budget;

import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.domain.adapter.AdapterSupport;
import java.util.Optional;

/**
 * The trusted upper bound on what one action can cost (ADR-0011). A bound exists only when every
 * one of these holds; otherwise the operation is denied rather than reserved on a guess:
 *
 * <ul>
 *   <li>the cost and support declarations are for the action's own adapter and operation;
 *   <li>the resolved action states a maximum amount;
 *   <li>the cost basis is an exact, synchronous requested amount (no metering delay);
 *   <li>the provider's declared per-call maximum exists, in the same currency, and covers it;
 *   <li>the provider guarantees that a refusal means no effect, so releasing capacity after a
 *       refusal can never hide a charge.
 * </ul>
 */
public final class CostBound {

  private CostBound() {}

  /**
   * The safe money bound of a money-moving action; empty when no safe bound exists. Callers check
   * {@link #spendsMoney} first: an action that moves no money needs no money bound.
   */
  public static Optional<Money> of(
      ResolvedAction action, AdapterSupport support, CostDeclaration cost) {
    if (!support.adapter().equals(action.adapter())
        || !cost.adapter().equals(action.adapter())
        || support.operation() != action.operation()
        || cost.operation() != action.operation()) {
      return Optional.empty();
    }
    if (!spendsMoney(action)) {
      return Optional.empty();
    }
    Optional<Money> requested = action.effect().maxAmount();
    Optional<Money> perCall = support.maxEffect().maxAmount();
    if (cost.basis() != CostDeclaration.CostBasis.EXACT_REQUESTED_AMOUNT
        || !cost.meteringDelay().isZero()
        || !support.rejectionMeansNoEffect()
        || requested.isEmpty()
        || perCall.isEmpty()
        || !requested.get().currency().equals(perCall.get().currency())
        || !requested.get().notGreaterThan(perCall.get())) {
      return Optional.empty();
    }
    return requested;
  }

  /** Whether the action moves money (registry-derived capability, not the tool name). */
  public static boolean spendsMoney(ResolvedAction action) {
    return action.capabilities().contains(Capability.SPEND_MONEY);
  }
}
