package dev.fuzegate.domain.resolution;

import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ScopeMode;
import dev.fuzegate.contracts.model.SelectorField;
import dev.fuzegate.contracts.model.SelectorMembership;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.ResourceSelector;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.task.TaskScope;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Trusted refund target resolution and task membership (ADR-0010, TINV-03, TASK-03). Same tenant is
 * never enough: the exact order, its current owner, its payment and the destination environment
 * must all be what this task allows. Every step fails closed.
 *
 * <ol>
 *   <li>{@link #precheck}: before the protected system is asked anything, the operation,
 *       environment, destination and the order itself must be in the contract. An order the task
 *       does not name never reaches the provider.
 *   <li>{@link #resolve}: with authoritative {@link OrderFacts}, the owner must be a named
 *       customer, the answer must be about exactly this tenant and order (no alias), selector
 *       membership must hold (approved snapshot or bounded dynamic rule, re-read from the protected
 *       system), the payment must be admitted the same way when the task names payments, and the
 *       amount must fit the refundable remaining amount in the order currency. Recipient and
 *       destination are taken from the trusted records, never from arguments.
 *   <li>{@link #revalidate}: immediately before an effect, a fresh resolution must match the bound
 *       target set (else a new approval is needed) and version (else the binding is stale).
 * </ol>
 */
public final class RefundResolution {

  private RefundResolution() {}

  public static Resolution<RefundScope> precheck(
      TaskContract contract,
      Environment runEnvironment,
      RefundCreateArguments arguments,
      RegisteredDestination destination) {
    if (contract.environment() != runEnvironment
        || destination.environment() != contract.environment()) {
      return Resolution.rejected(
          contract.environment() != runEnvironment
              ? ResolutionRejection.TASK_ENVIRONMENT_MISMATCH
              : ResolutionRejection.DESTINATION_NOT_ALLOWED);
    }
    if (!contract
        .destinations()
        .allowedDestinationClasses()
        .contains(destination.destinationClass())) {
      return Resolution.rejected(ResolutionRejection.DESTINATION_NOT_ALLOWED);
    }
    if (TaskScope.checkOperation(contract, Operation.REFUND_CREATE).isPresent()) {
      return Resolution.rejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
    }
    Set<ResourceId> customers = TaskScope.customers(contract);
    if (customers.isEmpty()) {
      return Resolution.rejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
    }
    ResourceId order = arguments.orderId();
    Optional<RefundScope> byOrderSelector = Optional.empty();
    Optional<RefundScope> byCustomerSelector = Optional.empty();
    for (ResourceScope scope : contract.resources()) {
      if (scope.kind() != ResourceKind.ORDER) {
        continue;
      }
      if (scope.mode() == ScopeMode.EXACT) {
        if (scope.resourceId().orElseThrow().equals(order)) {
          return Resolution.resolved(
              new RefundScope(order, customers, RefundScope.Basis.EXACT_ORDER, Optional.empty()));
        }
        continue;
      }
      ResourceSelector selector = scope.selector().orElseThrow();
      if (selector.field() == SelectorField.ORDER_ID && selector.values().contains(order)) {
        byOrderSelector =
            Optional.of(
                new RefundScope(
                    order, customers, RefundScope.Basis.ORDER_SELECTOR, Optional.of(selector)));
      } else if (selector.field() == SelectorField.CUSTOMER_ID && byCustomerSelector.isEmpty()) {
        Set<ResourceId> narrowed = new LinkedHashSet<>(selector.values());
        narrowed.retainAll(customers);
        if (!narrowed.isEmpty()) {
          byCustomerSelector =
              Optional.of(
                  new RefundScope(
                      order, narrowed, RefundScope.Basis.CUSTOMER_SELECTOR, Optional.of(selector)));
        }
      }
    }
    Optional<RefundScope> admitted =
        byOrderSelector.isPresent() ? byOrderSelector : byCustomerSelector;
    return admitted.isPresent()
        ? Resolution.resolved(admitted.get())
        : Resolution.rejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
  }

  public static Resolution<ResolvedRefund> resolve(
      TaskContract contract,
      RefundScope scope,
      RefundCreateArguments arguments,
      OrderFacts facts,
      RegisteredDestination destination,
      MembershipSource dynamicMembers,
      List<SelectorSnapshot> approvedSnapshots) {
    if (!facts.tenant().equals(contract.tenant()) || !facts.order().equals(arguments.orderId())) {
      return Resolution.rejected(ResolutionRejection.TARGET_MISMATCH);
    }
    if (!scope.order().equals(arguments.orderId())
        || !scope.allowedCustomers().contains(facts.customer())) {
      return Resolution.rejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
    }
    if (scope.basis() == RefundScope.Basis.CUSTOMER_SELECTOR) {
      Optional<ResolutionRejection> membership =
          membership(
              contract,
              ResourceKind.ORDER,
              scope.selector().orElseThrow(),
              scope.allowedCustomers(),
              facts.order(),
              dynamicMembers,
              approvedSnapshots,
              ResolutionRejection.TASK_SCOPE_VIOLATION);
      if (membership.isPresent()) {
        return Resolution.rejected(membership.get());
      }
    }
    Optional<ResolutionRejection> payment =
        paymentMembership(contract, facts, dynamicMembers, approvedSnapshots);
    if (payment.isPresent()) {
      return Resolution.rejected(payment.get());
    }
    if (!arguments.amount().currency().equals(facts.refundableRemaining().currency())) {
      return Resolution.rejected(ResolutionRejection.CURRENCY_MISMATCH);
    }
    if (!arguments.amount().notGreaterThan(facts.refundableRemaining())) {
      return Resolution.rejected(ResolutionRejection.AMOUNT_EXCEEDS_REFUNDABLE);
    }
    TargetSnapshot snapshot =
        new TargetSnapshot(
            contract.tenant(),
            contract.taskId(),
            contract.contractVersion(),
            facts.order(),
            facts.customer(),
            facts.payment(),
            facts.recipient(),
            destination,
            scope.basis(),
            facts.version());
    return Resolution.resolved(
        new ResolvedRefund(arguments, snapshot, facts.refundableRemaining()));
  }

  /**
   * Revalidates a bound snapshot against a fresh resolution immediately before the effect. A fresh
   * rejection wins (fail closed); otherwise any change of the target set requires a new approval
   * and any version change makes the binding stale.
   */
  public static Optional<ResolutionRejection> revalidate(
      TargetSnapshot bound, Resolution<ResolvedRefund> fresh) {
    return switch (fresh) {
      case Resolution.Rejected<ResolvedRefund> rejected -> Optional.of(rejected.reason());
      case Resolution.Resolved<ResolvedRefund> resolved ->
          bound.compareWith(resolved.value().snapshot());
    };
  }

  /**
   * Membership of one resource in a customer selector, established only from authoritative data: a
   * {@code BOUNDED_DYNAMIC} selector is re-resolved from the protected system and must list at most
   * {@code max_members} resources in total; a {@code SNAPSHOT} selector needs the approved snapshot
   * of this contract version, kind and selector. A matching customer id alone never proves
   * membership.
   */
  private static Optional<ResolutionRejection> membership(
      TaskContract contract,
      ResourceKind kind,
      ResourceSelector selector,
      Set<ResourceId> customers,
      ResourceId member,
      MembershipSource dynamicMembers,
      List<SelectorSnapshot> approvedSnapshots,
      ResolutionRejection notMember) {
    if (selector.membership() == SelectorMembership.BOUNDED_DYNAMIC) {
      Optional<MemberListing> listing =
          dynamicMembers.members(kind, Set.copyOf(customers), selector.maxMembers());
      if (listing.isEmpty()) {
        return Optional.of(ResolutionRejection.RESOLUTION_UNAVAILABLE);
      }
      if (!listing.get().complete() || listing.get().members().size() > selector.maxMembers()) {
        return Optional.of(ResolutionRejection.SELECTOR_BOUND_EXCEEDED);
      }
      return listing.get().members().contains(member) ? Optional.empty() : Optional.of(notMember);
    }
    List<SelectorSnapshot> forSelector =
        approvedSnapshots.stream()
            .filter(s -> s.kind() == kind && s.selector().equals(selector))
            .toList();
    if (forSelector.isEmpty()) {
      return Optional.of(ResolutionRejection.SELECTOR_SNAPSHOT_MISSING);
    }
    Optional<SelectorSnapshot> current =
        forSelector.stream()
            .filter(
                s ->
                    s.task().equals(contract.taskId())
                        && s.contractVersion() == contract.contractVersion()
                        && s.contractDigest().equals(contract.contractDigest()))
            .findFirst();
    if (current.isEmpty()) {
      return Optional.of(ResolutionRejection.SELECTOR_SNAPSHOT_STALE);
    }
    return current.get().members().contains(member)
        ? Optional.empty()
        : Optional.of(
            kind == ResourceKind.PAYMENT
                ? ResolutionRejection.PAYMENT_NOT_IN_SCOPE
                : ResolutionRejection.SELECTOR_SNAPSHOT_MISSING);
  }

  /**
   * The refund recipient is always the order's original payment. When the task names payments at
   * all, one PAYMENT scope must admit that exact payment: an EXACT scope naming it, or a
   * CUSTOMER_ID selector whose authoritative membership (bounded dynamic listing or approved
   * snapshot) contains it. PAYMENT selectors on other fields cannot be resolved against a payment
   * and admit nothing. A matching owner id alone is never proof of payment membership.
   */
  private static Optional<ResolutionRejection> paymentMembership(
      TaskContract contract,
      OrderFacts facts,
      MembershipSource dynamicMembers,
      List<SelectorSnapshot> approvedSnapshots) {
    boolean anyPaymentScope = false;
    Optional<ResolutionRejection> failure = Optional.empty();
    Set<ResourceId> taskCustomers = TaskScope.customers(contract);
    for (ResourceScope scope : contract.resources()) {
      if (scope.kind() != ResourceKind.PAYMENT) {
        continue;
      }
      anyPaymentScope = true;
      if (scope.mode() == ScopeMode.EXACT) {
        if (scope.resourceId().orElseThrow().equals(facts.payment())) {
          return Optional.empty();
        }
        continue;
      }
      ResourceSelector selector = scope.selector().orElseThrow();
      if (selector.field() != SelectorField.CUSTOMER_ID
          || !selector.values().contains(facts.customer())) {
        continue;
      }
      Set<ResourceId> customers = new LinkedHashSet<>(selector.values());
      customers.retainAll(taskCustomers);
      Optional<ResolutionRejection> membership =
          membership(
              contract,
              ResourceKind.PAYMENT,
              selector,
              customers,
              facts.payment(),
              dynamicMembers,
              approvedSnapshots,
              ResolutionRejection.PAYMENT_NOT_IN_SCOPE);
      if (membership.isEmpty()) {
        return Optional.empty();
      }
      if (failure.isEmpty() && membership.get() != ResolutionRejection.PAYMENT_NOT_IN_SCOPE) {
        failure = membership;
      }
    }
    if (!anyPaymentScope) {
      return Optional.empty();
    }
    return Optional.of(failure.orElse(ResolutionRejection.PAYMENT_NOT_IN_SCOPE));
  }
}
