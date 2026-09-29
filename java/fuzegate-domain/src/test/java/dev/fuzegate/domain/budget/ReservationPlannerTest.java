package dev.fuzegate.domain.budget;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResolvedDestination;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.domain.adapter.AdapterSupport;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Reservation planning from trusted inputs only (ADR-0011): every dimension is charged, the task
 * and root-lineage keys never depend on the run, version or retry, a missing safe cost bound
 * denies, and delegated work gets no budget.
 */
@Tag("AT-BUD-01")
@Tag("INV-07")
@Tag("TINV-08")
class ReservationPlannerTest {

  static final AdapterId PAYMENTS = new AdapterId("payments");
  static final AdapterSupport SUPPORT =
      new AdapterSupport(
          PAYMENTS,
          Operation.REFUND_CREATE,
          AdapterSupport.ConditionalWrite.RESOURCE_VERSION,
          AdapterSupport.Idempotency.PROVIDER_KEY,
          Optional.of(Duration.ofDays(7)),
          AdapterSupport.Receipts.PROVIDER_REFERENCE,
          AdapterSupport.Lookup.BY_IDEMPOTENCY_KEY,
          AdapterSupport.Cancellation.NONE,
          new AdapterSupport.EffectLimit(Optional.of(new Money(10_000, "USD")), 1),
          true);
  static final CostDeclaration COST =
      new CostDeclaration(
          PAYMENTS,
          Operation.REFUND_CREATE,
          CostDeclaration.CostBasis.EXACT_REQUESTED_AMOUNT,
          Duration.ZERO);
  static final TaskCeilings CEILINGS =
      new TaskCeilings(
          Optional.of(new Money(15_000, "USD")),
          Optional.of(new Money(10_000, "USD")),
          3,
          3,
          2,
          3,
          2,
          3_600);
  static final Optional<ExternalRef> RECIPIENT = Optional.of(new ExternalRef("pi-card-A-0001"));

  static TaskContract contract(long version, TaskCeilings ceilings, TaskLineage lineage) {
    TaskContract c = SampleContracts.taskContract();
    return new TaskContract(
        c.taskId(),
        version,
        c.tenant(),
        c.initiatingPrincipal(),
        c.workloads(),
        lineage,
        c.environment(),
        c.objective(),
        c.allowedOperations(),
        c.prohibitedOperations(),
        c.resources(),
        c.destinations(),
        ceilings,
        c.approvalObligations(),
        c.validity(),
        c.completionConditions(),
        c.provenance());
  }

  static TaskContract contract() {
    return contract(1, CEILINGS, new TaskLineage(Optional.empty(), SampleContracts.TASK_A));
  }

  static ResolvedAction refund(
      TaskContract contract, String run, long minor, ActionIdentity identity) {
    return new ResolvedAction(
        new ActionId("act-" + run + "-" + minor),
        new RequestId("req-1"),
        new IdempotencyKey("idem-1"),
        SampleContracts.ZERO_DIGEST,
        identity,
        new TaskBindingRef(
            contract.taskId(), contract.contractVersion(), contract.contractDigest()),
        PAYMENTS,
        new RefundCreateArguments(
            new ResourceId("order-A-1"), new Money(minor, "USD"), RefundReason.DAMAGED),
        List.of(
            new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")),
            new ResourceRef(ResourceKind.PAYMENT, new ResourceId("pay-A-1"))),
        Optional.of(
            new ResolvedDestination(
                new DestinationId("dest-synthetic-payments"), DestinationClass.PAYMENT_PROVIDER)),
        List.of(Capability.SPEND_MONEY),
        List.of(DataClass.PAYMENT),
        new EffectEstimate(
            Optional.of(new Money(minor, "USD")), 1, 1, 0, Reversibility.IRREVERSIBLE, true),
        SampleContracts.T0);
  }

  static ActionIdentity identity(String run) {
    return new ActionIdentity(
        SampleContracts.TENANT,
        SampleContracts.INITIATOR,
        SampleContracts.WORKLOAD,
        new RunId(run),
        Optional.empty(),
        List.of());
  }

  static ResolvedAction refund(TaskContract contract, String run, long minor) {
    return refund(contract, run, minor, identity(run));
  }

  static ReservationPlan planned(ReservationPlanner.Planning planning) {
    assertThat(planning).isInstanceOf(ReservationPlanner.Planned.class);
    return ((ReservationPlanner.Planned) planning).plan();
  }

  static ReservationPlanner.Planning rejected(BudgetRejection reason) {
    return new ReservationPlanner.Rejected(reason);
  }

  static List<String> keys(ReservationPlan plan) {
    return plan.lines().stream()
        .map(l -> l.dimension() + "/" + l.key() + "/" + l.unit() + "=" + l.amount())
        .toList();
  }

  @Test
  void aRefundReservesEveryDimensionFromTrustedInputs() {
    TaskContract contract = contract();
    ReservationPlan plan =
        planned(
            ReservationPlanner.plan(
                refund(contract, "run-1", 2_500), contract, SUPPORT, COST, RECIPIENT));
    String task = contract.taskId().value();
    assertThat(keys(plan))
        .containsExactlyInAnyOrder(
            "ROOT_LINEAGE/" + task + "/EFFECTS=1",
            "ROOT_LINEAGE/" + task + "/IRREVERSIBLE_EFFECTS=1",
            "ROOT_LINEAGE/" + task + "/MONEY_MINOR_UNITS=2500",
            "ROOT_LINEAGE/" + task + "/RECIPIENTS=1",
            "ROOT_LINEAGE/" + task + "/RECORDS=1",
            "TASK/" + task + "/EFFECTS=1",
            "TASK/" + task + "/IRREVERSIBLE_EFFECTS=1",
            "TASK/" + task + "/MONEY_MINOR_UNITS=2500",
            "TASK/" + task + "/RECIPIENTS=1",
            "TASK/" + task + "/RECORDS=1",
            "TENANT/tenant-acme/IN_FLIGHT=1",
            "TENANT/tenant-acme/COUNT=1",
            "TENANT/tenant-acme/MONEY_MINOR_UNITS=2500",
            "TENANT/tenant-acme/EFFECTS=1",
            "USER/user-support-lead-01/IN_FLIGHT=1",
            "USER/user-support-lead-01/MONEY_MINOR_UNITS=2500",
            "RUN/run-1/IN_FLIGHT=1",
            "RUN/run-1/COUNT=1",
            "TOOL/payments/IN_FLIGHT=1",
            "TOOL/payments/COUNT=1",
            "DESTINATION/dest-synthetic-payments/IN_FLIGHT=1",
            "DESTINATION/dest-synthetic-payments/MONEY_MINOR_UNITS=2500");
    // Lines are in one deterministic order: the lock order.
    assertThat(plan.lines().stream().map(BudgetLine::sortKey).toList()).isSorted();
    // Task lines carry the contract's own ceilings.
    assertThat(
            plan.lines().stream()
                .filter(l -> l.dimension() == ReservationDimension.TASK)
                .collect(Collectors.toMap(BudgetLine::unit, l -> l.taskCeiling().getAsLong())))
        .containsEntry(QuantityUnit.MONEY_MINOR_UNITS, 15_000L)
        .containsEntry(QuantityUnit.EFFECTS, 3L)
        .containsEntry(QuantityUnit.RECORDS, 3L)
        .containsEntry(QuantityUnit.RECIPIENTS, 2L)
        .containsEntry(QuantityUnit.IRREVERSIBLE_EFFECTS, 3L);
    assertThat(plan.effectClass()).contains(EffectClass.MONEY_MOVEMENT);
    assertThat(plan.maxAttempts()).isEqualTo(3);
    assertThat(plan.recipient()).isPresent();
    assertThat(plan.recipient().get().value())
        .doesNotContain("pi-card"); // pseudonymous in the ledger
  }

  @Test
  @Tag("TASK-07")
  @Tag("AT-TASK-16")
  void newRunsRetriesAndVersionsChargeTheSameTaskAndLineageKeys() {
    TaskContract v1 = contract();
    TaskContract v2 =
        contract(2, CEILINGS, new TaskLineage(Optional.empty(), SampleContracts.TASK_A));
    List<String> lineage =
        keys(
                planned(
                    ReservationPlanner.plan(
                        refund(v1, "run-1", 1_000), v1, SUPPORT, COST, RECIPIENT)))
            .stream()
            .filter(k -> k.startsWith("TASK/") || k.startsWith("ROOT_LINEAGE/"))
            .toList();
    for (ReservationPlan other :
        List.of(
            planned(
                ReservationPlanner.plan(
                    refund(v1, "run-restarted", 1_000), v1, SUPPORT, COST, RECIPIENT)),
            planned(
                ReservationPlanner.plan(
                    refund(v2, "run-2", 1_000), v2, SUPPORT, COST, RECIPIENT)))) {
      assertThat(keys(other))
          .filteredOn(k -> k.startsWith("TASK/") || k.startsWith("ROOT_LINEAGE/"))
          .containsExactlyElementsOf(lineage);
    }
  }

  @Test
  void noSafeCostBoundMeansDeny() {
    TaskContract contract = contract();
    ResolvedAction action = refund(contract, "run-1", 1_000);
    CostDeclaration metered =
        new CostDeclaration(
            PAYMENTS,
            Operation.REFUND_CREATE,
            CostDeclaration.CostBasis.METERED_UNBOUNDED,
            Duration.ofMinutes(5));
    AdapterSupport refusalMayCharge =
        new AdapterSupport(
            SUPPORT.adapter(),
            SUPPORT.operation(),
            SUPPORT.conditionalWrite(),
            SUPPORT.idempotency(),
            SUPPORT.keyRetention(),
            SUPPORT.receipts(),
            SUPPORT.lookup(),
            SUPPORT.cancellation(),
            SUPPORT.maxEffect(),
            false);
    AdapterSupport noMaximum =
        new AdapterSupport(
            SUPPORT.adapter(),
            SUPPORT.operation(),
            SUPPORT.conditionalWrite(),
            SUPPORT.idempotency(),
            SUPPORT.keyRetention(),
            SUPPORT.receipts(),
            SUPPORT.lookup(),
            SUPPORT.cancellation(),
            new AdapterSupport.EffectLimit(Optional.empty(), 1),
            true);
    CostDeclaration otherAdapter =
        new CostDeclaration(
            new AdapterId("other"),
            Operation.REFUND_CREATE,
            CostDeclaration.CostBasis.EXACT_REQUESTED_AMOUNT,
            Duration.ZERO);
    CostDeclaration noCost =
        new CostDeclaration(
            PAYMENTS, Operation.REFUND_CREATE, CostDeclaration.CostBasis.NO_COST, Duration.ZERO);
    assertThat(ReservationPlanner.plan(action, contract, SUPPORT, metered, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.NO_SAFE_COST_BOUND));
    assertThat(ReservationPlanner.plan(action, contract, refusalMayCharge, COST, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.NO_SAFE_COST_BOUND));
    assertThat(ReservationPlanner.plan(action, contract, noMaximum, COST, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.NO_SAFE_COST_BOUND));
    assertThat(ReservationPlanner.plan(action, contract, SUPPORT, otherAdapter, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.NO_SAFE_COST_BOUND));
    // A money-moving action is never reserved as if it were free.
    assertThat(ReservationPlanner.plan(action, contract, SUPPORT, noCost, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.NO_SAFE_COST_BOUND));
  }

  @Test
  void taskMoneyCeilingsAndCurrencyArePreconditions() {
    TaskCeilings mayNotSpend =
        new TaskCeilings(Optional.empty(), Optional.empty(), 3, 3, 2, 3, 2, 3_600);
    TaskContract noSpend =
        contract(1, mayNotSpend, new TaskLineage(Optional.empty(), SampleContracts.TASK_A));
    assertThat(
            ReservationPlanner.plan(
                refund(noSpend, "run-1", 100), noSpend, SUPPORT, COST, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.TASK_LIMIT_EXCEEDED));
    TaskCeilings eur =
        new TaskCeilings(
            Optional.of(new Money(15_000, "EUR")), Optional.empty(), 3, 3, 2, 3, 2, 3_600);
    TaskContract euroTask =
        contract(1, eur, new TaskLineage(Optional.empty(), SampleContracts.TASK_A));
    assertThat(
            ReservationPlanner.plan(
                refund(euroTask, "run-1", 100), euroTask, SUPPORT, COST, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.CURRENCY_MISMATCH));
    TaskCeilings smallSingle =
        new TaskCeilings(
            Optional.of(new Money(15_000, "USD")),
            Optional.of(new Money(2_000, "USD")),
            3,
            3,
            2,
            3,
            2,
            3_600);
    TaskContract small =
        contract(1, smallSingle, new TaskLineage(Optional.empty(), SampleContracts.TASK_A));
    assertThat(
            ReservationPlanner.plan(refund(small, "run-1", 2_001), small, SUPPORT, COST, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.TASK_LIMIT_EXCEEDED));
    assertThat(
            ReservationPlanner.plan(refund(small, "run-1", 2_000), small, SUPPORT, COST, RECIPIENT))
        .isInstanceOf(ReservationPlanner.Planned.class);
  }

  @Test
  @Tag("AT-DELEG-01")
  @Tag("INV-09")
  void delegatedWorkChildRunsAndDescendantTasksGetNoBudget() {
    TaskContract contract = contract();
    ActionIdentity child =
        new ActionIdentity(
            SampleContracts.TENANT,
            SampleContracts.INITIATOR,
            SampleContracts.WORKLOAD,
            new RunId("run-child"),
            Optional.of(new ActionId("act-parent")),
            List.of());
    ActionIdentity delegated =
        new ActionIdentity(
            SampleContracts.TENANT,
            SampleContracts.INITIATOR,
            SampleContracts.WORKLOAD,
            new RunId("run-2"),
            Optional.empty(),
            List.of(new WorkloadId("wl-parent")));
    assertThat(
            ReservationPlanner.plan(
                refund(contract, "run-child", 100, child), contract, SUPPORT, COST, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.DELEGATION_UNSUPPORTED));
    assertThat(
            ReservationPlanner.plan(
                refund(contract, "run-2", 100, delegated), contract, SUPPORT, COST, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.DELEGATION_UNSUPPORTED));
    // Inconsistent lineages (a parent with the task as its own root, another root without a
    // parent) cannot be constructed: TaskContract refuses them. A successor is planned against its
    // root lineage (aSuccessorTaskDrawsOnItsRootLineagesAggregateBudget).
  }

  /**
   * Phase 10: a successor of a terminal lineage names its predecessor and keeps the root; it gets
   * no new budget, only the root lineage's aggregate one (the ROOT_LINEAGE line is keyed by the
   * root, never by the successor).
   */
  @Test
  @Tag("AT-TASK-14")
  @Tag("TASK-07")
  void aSuccessorTaskDrawsOnItsRootLineagesAggregateBudget() {
    TaskContract successor =
        contract(
            1,
            CEILINGS,
            new TaskLineage(Optional.of(new TaskId("task-parent")), new TaskId("task-root")));
    ReservationPlanner.Planning planning =
        ReservationPlanner.plan(
            refund(successor, "run-1", 100), successor, SUPPORT, COST, RECIPIENT);
    assertThat(planning).isInstanceOf(ReservationPlanner.Planned.class);
    ReservationPlan plan = ((ReservationPlanner.Planned) planning).plan();
    assertThat(plan.rootTask()).isEqualTo(new TaskId("task-root"));
  }

  @Test
  void aStaleBindingOrAnOversizedFanOutIsRefused() {
    TaskContract v1 = contract();
    TaskContract v2 =
        contract(2, CEILINGS, new TaskLineage(Optional.empty(), SampleContracts.TASK_A));
    assertThat(ReservationPlanner.plan(refund(v1, "run-1", 100), v2, SUPPORT, COST, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.TASK_STATE_CHANGED));
    ResolvedAction base = refund(v1, "run-1", 100);
    ResolvedAction wide =
        new ResolvedAction(
            base.actionId(),
            base.requestId(),
            base.idempotencyKey(),
            base.requestDigest(),
            base.identity(),
            base.task(),
            base.adapter(),
            base.arguments(),
            base.targets(),
            base.destination(),
            base.capabilities(),
            base.dataClasses(),
            new EffectEstimate(
                base.effect().maxAmount(), 2, 1, 0, Reversibility.IRREVERSIBLE, true),
            base.resolvedAt());
    assertThat(ReservationPlanner.plan(wide, v1, SUPPORT, COST, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.FAN_OUT_EXCEEDED));
    // A recipient the resolved effect does not declare is refused too.
    ResolvedAction noRecipients =
        new ResolvedAction(
            base.actionId(),
            base.requestId(),
            base.idempotencyKey(),
            base.requestDigest(),
            base.identity(),
            base.task(),
            base.adapter(),
            base.arguments(),
            base.targets(),
            base.destination(),
            base.capabilities(),
            base.dataClasses(),
            new EffectEstimate(
                base.effect().maxAmount(), 1, 0, 0, Reversibility.IRREVERSIBLE, true),
            base.resolvedAt());
    assertThat(ReservationPlanner.plan(noRecipients, v1, SUPPORT, COST, RECIPIENT))
        .isEqualTo(rejected(BudgetRejection.FAN_OUT_EXCEEDED));
  }

  @Test
  void accountingSemanticsFollowTheUnit() {
    assertThat(LineSemantics.of(QuantityUnit.IN_FLIGHT)).isEqualTo(LineSemantics.GAUGE);
    assertThat(LineSemantics.of(QuantityUnit.COUNT)).isEqualTo(LineSemantics.REQUEST);
    for (QuantityUnit unit :
        List.of(
            QuantityUnit.MONEY_MINOR_UNITS,
            QuantityUnit.EFFECTS,
            QuantityUnit.IRREVERSIBLE_EFFECTS,
            QuantityUnit.RECORDS,
            QuantityUnit.RECIPIENTS,
            QuantityUnit.BYTES,
            QuantityUnit.TOKENS)) {
      assertThat(LineSemantics.of(unit)).as(unit.name()).isEqualTo(LineSemantics.CONSUMABLE);
    }
    assertThat(BudgetPeriod.DAY.accountPeriod(SampleContracts.T0)).isEqualTo("D20260923");
    assertThat(BudgetPeriod.CUMULATIVE.accountPeriod(SampleContracts.T0)).isEqualTo("ALL");
  }
}
