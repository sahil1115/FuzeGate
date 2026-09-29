package dev.fuzegate.domain.resolution;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.Types;

/**
 * Authoritative facts about an order, as answered by the protected system to a trusted adapter.
 * Nothing here comes from the agent or its rationale. Identifiers are compared exactly: an answer
 * about a differently spelled or aliased order is not an answer about the requested order.
 *
 * @param tenant tenant the protected system reports
 * @param order immutable order id
 * @param customer current owning customer
 * @param payment immutable id of the order's original payment
 * @param recipient authoritative refund recipient (the original payment instrument reference)
 * @param refundableRemaining refundable remaining amount, in the order currency
 * @param version opaque resource version (ETag) of the order
 */
public record OrderFacts(
    TenantId tenant,
    ResourceId order,
    ResourceId customer,
    ResourceId payment,
    ExternalRef recipient,
    Money refundableRemaining,
    String version) {

  public OrderFacts {
    Checks.present(tenant, "tenant_id");
    Checks.present(order, "order_id");
    Checks.present(customer, "customer_id");
    Checks.present(payment, "payment_id");
    Checks.present(recipient, "recipient");
    Checks.present(refundableRemaining, "refundable_remaining");
    Checks.rule(refundableRemaining.minorUnits() >= 0, "refundable_remaining", "not negative");
    Checks.rule(
        version != null && Types.OPAQUE_VERSION.matcher(version).matches(), "version", "format");
  }
}
