package dev.fuzegate.policy.decision;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import java.util.Optional;

/**
 * The target of an action with trusted facts only. For effects, the owning customer and the amount
 * come from trusted resolution (Phase 5); for reads the owning customer is confirmed by the
 * protected system itself.
 *
 * @param kind resource kind
 * @param id resource id
 * @param owningCustomer trusted owning customer, when resolved
 * @param amount trusted amount, for money-moving operations
 */
public record Target(
    ResourceKind kind, ResourceId id, Optional<ResourceId> owningCustomer, Optional<Money> amount) {

  public Target {
    Checks.present(kind, "kind");
    Checks.present(id, "id");
    Checks.present(owningCustomer, "owning_customer");
    Checks.present(amount, "amount");
  }
}
