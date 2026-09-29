package dev.fuzegate.domain.resolution;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * The resolved target set of one refund at one moment: exactly what an approval is bound to and
 * what must still hold immediately before the effect (TINV-03). The target set (task version,
 * order, owner, payment, recipient, destination, admitting scope) is separated from the mutable
 * resource version, so a caller can tell "the same targets changed state" (stale version) from "the
 * targets themselves changed" (a new approval is required).
 *
 * @param tenant tenant
 * @param task task id
 * @param contractVersion contract version the resolution was made under
 * @param order order
 * @param customer owning customer at resolution
 * @param payment original payment
 * @param recipient authoritative refund recipient
 * @param destination registered destination
 * @param basis contract entry that admitted the order
 * @param orderVersion order version (ETag) at resolution
 */
public record TargetSnapshot(
    TenantId tenant,
    TaskId task,
    long contractVersion,
    ResourceId order,
    ResourceId customer,
    ResourceId payment,
    ExternalRef recipient,
    RegisteredDestination destination,
    RefundScope.Basis basis,
    String orderVersion) {

  public TargetSnapshot {
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task_id");
    Checks.range(contractVersion, 1, Integer.MAX_VALUE, "contract_version");
    Checks.present(order, "order_id");
    Checks.present(customer, "customer_id");
    Checks.present(payment, "payment_id");
    Checks.present(recipient, "recipient");
    Checks.present(destination, "destination");
    Checks.present(basis, "basis");
    Checks.rule(
        orderVersion != null && Types.OPAQUE_VERSION.matcher(orderVersion).matches(),
        "order_version",
        "format");
  }

  private JsonObject targetSet() {
    return JsonObject.builder()
        .put("tenant_id", tenant.value())
        .put("task_id", task.value())
        .put("contract_version", contractVersion)
        .put("order_id", order.value())
        .put("customer_id", customer.value())
        .put("payment_id", payment.value())
        .put("recipient", recipient.value())
        .put("destination_id", destination.id().value())
        .put("destination_class", destination.destinationClass().wire())
        .put("environment", destination.environment().wire())
        .put("basis", basis.name())
        .build();
  }

  /** Digest of the target set only (stable across version changes of the same targets). */
  public Digest targetSetDigest() {
    return Digests.of(DigestDomain.TARGET_SNAPSHOT, targetSet());
  }

  /** Digest of the whole snapshot, including the resource version. */
  public Digest digest() {
    return Digests.of(
        DigestDomain.TARGET_SNAPSHOT,
        JsonObject.builder()
            .put("target_set", targetSet())
            .put("order_version", orderVersion)
            .build());
  }

  /**
   * Compares a snapshot bound earlier (this) with a fresh resolution. A changed target set voids
   * the binding and needs a new approval; a changed version of the same targets is stale.
   */
  public Optional<ResolutionRejection> compareWith(TargetSnapshot current) {
    if (!targetSet().equals(current.targetSet())) {
      return Optional.of(ResolutionRejection.TARGET_SET_CHANGED);
    }
    if (!orderVersion.equals(current.orderVersion)) {
      return Optional.of(ResolutionRejection.RESOURCE_VERSION_CHANGED);
    }
    return Optional.empty();
  }
}
