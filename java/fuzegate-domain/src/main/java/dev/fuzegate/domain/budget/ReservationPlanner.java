package dev.fuzegate.domain.budget;

import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.adapter.AdapterSupport;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

/**
 * Plans the atomic reservation of one action (ADR-0011). Pure and deterministic: the same trusted
 * inputs always give the same lines. It refuses, rather than guesses, whenever a safe bound is
 * missing. Lines, with the dimension keys they charge:
 *
 * <ul>
 *   <li>TENANT (tenant): IN_FLIGHT 1, COUNT 1, money, EFFECTS;
 *   <li>USER (initiating principal): IN_FLIGHT 1, money;
 *   <li>RUN (run): IN_FLIGHT 1, COUNT 1 (the run's iteration count);
 *   <li>TOOL (adapter): IN_FLIGHT 1, COUNT 1;
 *   <li>DESTINATION (registered destination, if any): IN_FLIGHT 1, money;
 *   <li>TASK and ROOT_LINEAGE (task and root task ids): money, EFFECTS, IRREVERSIBLE_EFFECTS,
 *       RECORDS and RECIPIENTS, each also capped by the current contract's ceiling.
 * </ul>
 *
 * <p>Money and effect lines appear only when the action moves money or has a durable effect. The
 * run, a new contract version or a retry never changes which task and root-lineage keys are
 * charged, so none of them can reset a task allowance.
 */
public final class ReservationPlanner {

  private ReservationPlanner() {}

  /** Planning outcome. */
  public sealed interface Planning permits Planned, Rejected {}

  /**
   * The action may try to reserve these lines.
   *
   * @param plan the plan
   */
  public record Planned(ReservationPlan plan) implements Planning {}

  /**
   * The action cannot be reserved at all.
   *
   * @param reason stable reason
   */
  public record Rejected(BudgetRejection reason) implements Planning {}

  public static Planning plan(
      ResolvedAction action,
      TaskContract contract,
      AdapterSupport support,
      CostDeclaration cost,
      Optional<ExternalRef> recipient) {
    // Pilot: no delegated work, child runs or concurrent descendant tasks, and no new budget for
    // them. The one task with a parent is a successor of a terminal lineage (Phase 10, ADR-0015):
    // it names its predecessor and keeps the root, so it draws on the root lineage's aggregate
    // limits. The database admits it only when every task of its lineage is terminal.
    boolean root =
        contract.lineage().parent().isEmpty()
            && contract.lineage().root().equals(contract.taskId());
    boolean successor =
        contract.lineage().parent().isPresent()
            && !contract.lineage().parent().get().equals(contract.taskId())
            && !contract.lineage().root().equals(contract.taskId());
    if (action.identity().parentAction().isPresent()
        || !action.identity().delegationChain().isEmpty()
        || !(root || successor)) {
      return new Rejected(BudgetRejection.DELEGATION_UNSUPPORTED);
    }
    if (!action.task().taskId().equals(contract.taskId())
        || action.task().contractVersion() != contract.contractVersion()
        || !action.task().contractDigest().equals(contract.contractDigest())
        || !action.identity().tenant().equals(contract.tenant())) {
      return new Rejected(BudgetRejection.TASK_STATE_CHANGED);
    }
    if (!support.adapter().equals(action.adapter())
        || !cost.adapter().equals(action.adapter())
        || support.operation() != action.operation()
        || cost.operation() != action.operation()
        || cost.basis() == CostDeclaration.CostBasis.METERED_UNBOUNDED) {
      return new Rejected(BudgetRejection.NO_SAFE_COST_BOUND);
    }
    boolean spends = CostBound.spendsMoney(action);
    Optional<Money> spend = spends ? CostBound.of(action, support, cost) : Optional.empty();
    if (spends ? spend.isEmpty() : cost.basis() != CostDeclaration.CostBasis.NO_COST) {
      return new Rejected(BudgetRejection.NO_SAFE_COST_BOUND);
    }
    TaskCeilings ceilings = contract.ceilings();
    if (spend.isPresent()) {
      Optional<BudgetRejection> money = taskMoney(spend.get(), ceilings);
      if (money.isPresent()) {
        return new Rejected(money.get());
      }
    }
    long records = action.effect().maxRecords();
    long recipients = recipient.isPresent() ? 1 : 0;
    // One trusted recipient per action (pilot): it must be exactly what the resolved effect
    // declares, or the recipient ceilings would count less than the effect reaches.
    if (records > support.maxEffect().maxRecords()
        || recipients > action.effect().maxRecipients()
        || action.effect().maxRecipients() > 1) {
      return new Rejected(BudgetRejection.FAN_OUT_EXCEEDED);
    }
    boolean durable = action.effect().durableSideEffects();
    Optional<EffectClass> effectClass = EffectClass.of(action.capabilities(), durable);
    boolean counterparty =
        effectClass.equals(Optional.of(EffectClass.MONEY_MOVEMENT))
            || effectClass.equals(Optional.of(EffectClass.DATA_EGRESS));
    if (recipient.isEmpty() && (action.effect().maxRecipients() > 0 || counterparty)) {
      return new Rejected(BudgetRejection.RECIPIENT_UNRESOLVED);
    }
    boolean irreversible = durable && action.effect().reversibility() != Reversibility.REVERSIBLE;

    List<BudgetLine> lines = new ArrayList<>();
    String tenant = action.identity().tenant().value();
    String user = action.identity().initiatingPrincipal().value();
    String run = action.identity().run().value();
    String tool = action.adapter().value();
    Optional<String> destination = action.destination().map(d -> d.id().value());

    lines.add(count(ReservationDimension.TENANT, tenant, QuantityUnit.IN_FLIGHT));
    lines.add(count(ReservationDimension.TENANT, tenant, QuantityUnit.COUNT));
    lines.add(count(ReservationDimension.USER, user, QuantityUnit.IN_FLIGHT));
    lines.add(count(ReservationDimension.RUN, run, QuantityUnit.IN_FLIGHT));
    lines.add(count(ReservationDimension.RUN, run, QuantityUnit.COUNT));
    lines.add(count(ReservationDimension.TOOL, tool, QuantityUnit.IN_FLIGHT));
    lines.add(count(ReservationDimension.TOOL, tool, QuantityUnit.COUNT));
    destination.ifPresent(
        d -> lines.add(count(ReservationDimension.DESTINATION, d, QuantityUnit.IN_FLIGHT)));
    if (spend.isPresent()) {
      Money m = spend.get();
      lines.add(money(ReservationDimension.TENANT, tenant, m, OptionalLong.empty()));
      lines.add(money(ReservationDimension.USER, user, m, OptionalLong.empty()));
      destination.ifPresent(
          d -> lines.add(money(ReservationDimension.DESTINATION, d, m, OptionalLong.empty())));
    }
    if (durable) {
      lines.add(count(ReservationDimension.TENANT, tenant, QuantityUnit.EFFECTS));
    }
    for (ReservationDimension lineage :
        List.of(ReservationDimension.TASK, ReservationDimension.ROOT_LINEAGE)) {
      String key =
          lineage == ReservationDimension.TASK
              ? contract.taskId().value()
              : contract.lineage().root().value();
      if (spend.isPresent()) {
        long ceiling = ceilings.maxTotalSpend().orElseThrow().minorUnits();
        lines.add(money(lineage, key, spend.get(), OptionalLong.of(ceiling)));
      }
      if (durable) {
        lines.add(capped(lineage, key, QuantityUnit.EFFECTS, 1, ceilings.maxEffects(), false));
      }
      if (irreversible) {
        lines.add(
            capped(
                lineage,
                key,
                QuantityUnit.IRREVERSIBLE_EFFECTS,
                1,
                ceilings.maxIrreversibleEffects(),
                false));
      }
      lines.add(capped(lineage, key, QuantityUnit.RECORDS, records, ceilings.maxRecords(), false));
      lines.add(
          capped(
              lineage,
              key,
              QuantityUnit.RECIPIENTS,
              recipients,
              ceilings.maxRecipients(),
              recipient.isPresent()));
    }
    return new Planned(
        new ReservationPlan(
            action,
            contract.lineage().root(),
            lines,
            effectClass,
            spend,
            records,
            irreversible,
            recipient.map(r -> recipientDigest(action, r)),
            Math.toIntExact(ceilings.maxRetriesPerAction() + 1),
            Duration.ofSeconds(ceilings.maxDurationSeconds())));
  }

  /** Pseudonymous, tenant-scoped digest of a trusted recipient reference. */
  public static Digest recipientDigest(ResolvedAction action, ExternalRef recipient) {
    return recipientDigest(action.identity().tenant(), recipient);
  }

  /** The same digest from the tenant alone (it depends on nothing else). */
  public static Digest recipientDigest(
      dev.fuzegate.contracts.model.TenantId tenant, ExternalRef recipient) {
    return Digests.of(
        DigestDomain.EFFECT_RECIPIENT,
        JsonObject.builder()
            .put("tenant_id", tenant.value())
            .put("recipient", recipient.value())
            .build());
  }

  private static Optional<BudgetRejection> taskMoney(Money spend, TaskCeilings ceilings) {
    if (ceilings.maxTotalSpend().isEmpty()) {
      return Optional.of(BudgetRejection.TASK_LIMIT_EXCEEDED); // the task may not spend
    }
    Money total = ceilings.maxTotalSpend().get();
    if (!total.currency().equals(spend.currency())) {
      return Optional.of(BudgetRejection.CURRENCY_MISMATCH);
    }
    if (!spend.notGreaterThan(total)
        || ceilings.maxSingleSpend().map(single -> !spend.notGreaterThan(single)).orElse(false)) {
      return Optional.of(BudgetRejection.TASK_LIMIT_EXCEEDED);
    }
    return Optional.empty();
  }

  private static BudgetLine count(ReservationDimension dimension, String key, QuantityUnit unit) {
    return new BudgetLine(dimension, key, unit, Optional.empty(), 1, OptionalLong.empty(), false);
  }

  private static BudgetLine capped(
      ReservationDimension dimension,
      String key,
      QuantityUnit unit,
      long amount,
      long ceiling,
      boolean recipientLine) {
    return new BudgetLine(
        dimension, key, unit, Optional.empty(), amount, OptionalLong.of(ceiling), recipientLine);
  }

  private static BudgetLine money(
      ReservationDimension dimension, String key, Money money, OptionalLong ceiling) {
    return new BudgetLine(
        dimension,
        key,
        QuantityUnit.MONEY_MINOR_UNITS,
        Optional.of(money.currency()),
        money.minorUnits(),
        ceiling,
        false);
  }
}
