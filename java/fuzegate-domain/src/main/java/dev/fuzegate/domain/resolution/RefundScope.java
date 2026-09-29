package dev.fuzegate.domain.resolution;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.task.ResourceSelector;
import java.util.Optional;
import java.util.Set;

/**
 * What the task contract admits for one refund order, established before the protected system is
 * asked anything: an order outside the task never reaches the provider.
 *
 * @param order requested order id
 * @param allowedCustomers customers the order's owner must be one of (never empty)
 * @param basis which contract entry admits the order
 * @param selector the admitting selector, for selector bases
 */
public record RefundScope(
    ResourceId order,
    Set<ResourceId> allowedCustomers,
    Basis basis,
    Optional<ResourceSelector> selector) {

  /** Contract entry kinds that can admit an order, most specific first. */
  public enum Basis {
    /** The contract names this exact order. */
    EXACT_ORDER,
    /** An ORDER_ID selector lists this order. */
    ORDER_SELECTOR,
    /** A CUSTOMER_ID selector: membership depends on the order's current owner. */
    CUSTOMER_SELECTOR
  }

  public RefundScope {
    Checks.present(order, "order_id");
    allowedCustomers = Set.copyOf(allowedCustomers);
    Checks.rule(!allowedCustomers.isEmpty(), "allowed_customers", "at least one customer");
    Checks.present(basis, "basis");
    Checks.present(selector, "selector");
    Checks.rule(
        (basis == Basis.EXACT_ORDER) == selector.isEmpty(),
        "selector",
        "selector present exactly for selector bases");
  }
}
