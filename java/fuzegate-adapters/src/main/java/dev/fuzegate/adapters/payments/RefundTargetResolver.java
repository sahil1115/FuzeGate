package dev.fuzegate.adapters.payments;

import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.adapter.AdapterSupport;
import dev.fuzegate.domain.adapter.SemanticRequirements;
import dev.fuzegate.domain.resolution.RefundResolution;
import dev.fuzegate.domain.resolution.RefundScope;
import dev.fuzegate.domain.resolution.Resolution;
import dev.fuzegate.domain.resolution.ResolutionRejection;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.domain.resolution.SelectorSnapshot;
import dev.fuzegate.domain.resolution.TargetSnapshot;
import java.util.List;
import java.util.Optional;

/**
 * Executor-side trusted resolution of a refund target (ADR-0010): the task pre-check runs first, so
 * an order the task does not name never reaches the provider; the adapter's declared semantics must
 * cover the operation; the provider is then asked, restricted to the task's customers; and selector
 * membership of the order and, when the task names payments, of its payment is re-resolved from the
 * provider (bounded dynamic) or checked against the approved snapshot of that kind and selector.
 */
public final class RefundTargetResolver {

  private final RefundAdapter adapter;
  private final AdapterSupport declared;

  public RefundTargetResolver(RefundAdapter adapter) {
    this(adapter, RefundAdapter.SUPPORT);
  }

  /**
   * Creates a resolver that checks an explicit declaration (tests use a deficient one).
   *
   * @param adapter the payments adapter
   * @param declared the adapter's declared semantics
   */
  public RefundTargetResolver(RefundAdapter adapter, AdapterSupport declared) {
    this.adapter = adapter;
    this.declared = declared;
  }

  public Resolution<ResolvedRefund> resolve(
      TaskContract contract,
      Environment runEnvironment,
      RefundCreateArguments arguments,
      List<SelectorSnapshot> approvedSnapshots) {
    Resolution<RefundScope> precheck =
        RefundResolution.precheck(contract, runEnvironment, arguments, adapter.destination());
    if (!(precheck instanceof Resolution.Resolved<RefundScope> admitted)) {
      return Resolution.rejected(((Resolution.Rejected<RefundScope>) precheck).reason());
    }
    if (!SemanticRequirements.missing(
            declared, Operation.REFUND_CREATE, Optional.of(arguments.amount()))
        .isEmpty()) {
      return Resolution.rejected(ResolutionRejection.ADAPTER_UNSUPPORTED);
    }
    RefundScope scope = admitted.value();
    return switch (adapter.order(
        contract.tenant(), arguments.orderId(), scope.allowedCustomers())) {
      case RefundAdapter.NotFound _ -> Resolution.rejected(ResolutionRejection.TARGET_NOT_FOUND);
      case RefundAdapter.Failed _ ->
          Resolution.rejected(ResolutionRejection.RESOLUTION_UNAVAILABLE);
      case RefundAdapter.Found found ->
          RefundResolution.resolve(
              contract,
              scope,
              arguments,
              found.facts(),
              adapter.destination(),
              (kind, customers, maxMembers) ->
                  adapter.members(contract.tenant(), kind, customers, maxMembers),
              approvedSnapshots);
    };
  }

  /**
   * Re-resolves from authoritative records immediately before an effect and compares with the bound
   * snapshot: empty only if nothing material changed.
   */
  public Optional<ResolutionRejection> revalidate(
      TargetSnapshot bound,
      TaskContract contract,
      Environment runEnvironment,
      RefundCreateArguments arguments,
      List<SelectorSnapshot> approvedSnapshots) {
    return RefundResolution.revalidate(
        bound, resolve(contract, runEnvironment, arguments, approvedSnapshots));
  }
}
