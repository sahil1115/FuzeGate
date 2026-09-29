package dev.fuzegate.domain.resolution;

import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResolvedDestination;
import dev.fuzegate.contracts.action.ResourceVersion;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * A refund whose targets, recipient, destination and preconditions were all resolved from trusted
 * records and admitted by the task (the inputs to {@code ResolvedAction} and the approval binding).
 *
 * @param arguments the agent's canonical arguments (order, amount, reason only)
 * @param snapshot resolved target set and version
 * @param refundableRemaining refundable remaining amount at resolution
 */
public record ResolvedRefund(
    RefundCreateArguments arguments, TargetSnapshot snapshot, Money refundableRemaining) {

  public ResolvedRefund {
    Checks.present(arguments, "arguments");
    Checks.present(snapshot, "snapshot");
    Checks.present(refundableRemaining, "refundable_remaining");
    Checks.rule(
        arguments.orderId().equals(snapshot.order()), "snapshot", "snapshot is for another order");
  }

  /** Immutable resolved targets: customer, order and the original payment. */
  public List<ResourceRef> targets() {
    return List.of(
        new ResourceRef(ResourceKind.CUSTOMER, snapshot.customer()),
        new ResourceRef(ResourceKind.ORDER, snapshot.order()),
        new ResourceRef(ResourceKind.PAYMENT, snapshot.payment()));
  }

  /** The versions an approval and the conditional write bind to. */
  public List<ResourceVersion> resourceVersions() {
    return List.of(
        new ResourceVersion(
            new ResourceRef(ResourceKind.ORDER, snapshot.order()), snapshot.orderVersion()));
  }

  public ResolvedDestination destination() {
    return snapshot.destination().resolved();
  }

  /**
   * Whether this resolution is the resolution of {@code action}: same tenant, task binding,
   * arguments (order, amount, reason), resolved targets and destination. A send uses the action's
   * committed idempotency record only together with its own resolution.
   */
  public boolean matches(ResolvedAction action) {
    return action.arguments().equals(arguments)
        && action.identity().tenant().equals(snapshot.tenant())
        && action.task().taskId().equals(snapshot.task())
        && action.task().contractVersion() == snapshot.contractVersion()
        && Set.copyOf(action.targets()).equals(Set.copyOf(targets()))
        && action.destination().equals(Optional.of(destination()));
  }
}
