package dev.fuzegate.domain.task;

import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ScopeMode;
import dev.fuzegate.contracts.model.SelectorField;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.ResourceSelector;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

/**
 * Deterministic task-scope checks (TINV-02, TINV-03). The contract's structured constraints are the
 * boundary; its objective text is never consulted. Every check fails closed: a contract that does
 * not name a customer scope cannot authorize a customer-data read.
 */
public final class TaskScope {

  private TaskScope() {}

  /**
   * Confirms the contract itself authorizes this run: same tenant, environment and initiating
   * principal, and the workload (and run, if the contract restricts it) is listed.
   */
  public static Optional<TaskRejection> checkRun(TaskContract contract, RunContext run) {
    if (!contract.tenant().equals(run.tenant())) {
      return Optional.of(TaskRejection.TASK_NOT_ASSIGNED);
    }
    if (contract.environment() != run.environment()) {
      return Optional.of(TaskRejection.TASK_ENVIRONMENT_MISMATCH);
    }
    if (!contract.initiatingPrincipal().equals(run.principal())) {
      return Optional.of(TaskRejection.TASK_NOT_ASSIGNED);
    }
    boolean listed = false;
    for (WorkloadBinding binding : contract.workloads()) {
      if (binding.workload().equals(run.workload())
          && binding.run().map(r -> r.equals(run.run())).orElse(true)) {
        listed = true;
        break;
      }
    }
    return listed ? Optional.empty() : Optional.of(TaskRejection.TASK_NOT_ASSIGNED);
  }

  /** The operation must be allowed and not prohibited by the contract. */
  public static Optional<TaskRejection> checkOperation(TaskContract contract, Operation operation) {
    if (!contract.allowedOperations().contains(operation)
        || contract.prohibitedOperations().contains(operation)) {
      return Optional.of(TaskRejection.TASK_SCOPE_VIOLATION);
    }
    return Optional.empty();
  }

  /**
   * A read target admitted by the contract, with the customers the protected system must confirm it
   * belongs to.
   *
   * @param kind resource kind
   * @param id resource id
   * @param allowedCustomers customers named by the contract; the adapter requires the protected
   *     system to confirm the resource belongs to one of them
   */
  public record ReadTarget(ResourceKind kind, ResourceId id, Set<ResourceId> allowedCustomers) {
    public ReadTarget {
      allowedCustomers = Set.copyOf(allowedCustomers);
    }
  }

  /**
   * Checks that a ticket or order is inside the contract's resource scope.
   *
   * <p>Admitted when the contract names the exact resource, or holds a bounded selector for that
   * kind on the resource's own id or on its customer. The contract must also name at least one
   * customer; the protected system must then confirm the resource belongs to one of them, so a
   * selector can never widen access past the named customers.
   */
  public static Optional<ReadTarget> admitRead(
      TaskContract contract, ResourceKind kind, ResourceId id) {
    if (kind != ResourceKind.TICKET && kind != ResourceKind.ORDER) {
      return Optional.empty();
    }
    Set<ResourceId> customers = customers(contract);
    if (customers.isEmpty()) {
      return Optional.empty();
    }
    SelectorField ownField =
        kind == ResourceKind.TICKET ? SelectorField.TICKET_ID : SelectorField.ORDER_ID;
    for (ResourceScope scope : contract.resources()) {
      if (scope.kind() != kind) {
        continue;
      }
      if (scope.mode() == ScopeMode.EXACT && scope.resourceId().orElseThrow().equals(id)) {
        return Optional.of(new ReadTarget(kind, id, customers));
      }
      if (scope.mode() == ScopeMode.SELECTOR) {
        ResourceSelector selector = scope.selector().orElseThrow();
        if (selector.field() == ownField && selector.values().contains(id)) {
          return Optional.of(new ReadTarget(kind, id, customers));
        }
        if (selector.field() == SelectorField.CUSTOMER_ID) {
          Set<ResourceId> narrowed = new LinkedHashSet<>(selector.values());
          narrowed.retainAll(customers);
          if (!narrowed.isEmpty()) {
            return Optional.of(new ReadTarget(kind, id, narrowed));
          }
        }
      }
    }
    return Optional.empty();
  }

  /**
   * Whether a target is inside the contract's resource scope (TINV-03, TASK-03). When the owning
   * customer is known from a trusted source, it must also be one of the customers the contract
   * admits for that resource: an order that is listed in the contract but now belongs to another
   * customer is out of scope. A customer the contract does not name is never admitted.
   */
  public static boolean admitTarget(
      TaskContract contract,
      ResourceKind kind,
      ResourceId id,
      Optional<ResourceId> owningCustomer) {
    return admitRead(contract, kind, id)
        .map(target -> owningCustomer.map(target.allowedCustomers()::contains).orElse(true))
        .orElse(false);
  }

  /** Customers named by the contract (exact CUSTOMER entries or CUSTOMER_ID selectors on them). */
  public static Set<ResourceId> customers(TaskContract contract) {
    Set<ResourceId> customers = new LinkedHashSet<>();
    for (ResourceScope scope : contract.resources()) {
      if (scope.kind() != ResourceKind.CUSTOMER) {
        continue;
      }
      if (scope.mode() == ScopeMode.EXACT) {
        customers.add(scope.resourceId().orElseThrow());
      } else if (scope.selector().orElseThrow().field() == SelectorField.CUSTOMER_ID) {
        customers.addAll(scope.selector().orElseThrow().values());
      }
    }
    return customers;
  }
}
