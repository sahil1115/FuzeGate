package dev.fuzegate.domain.budget;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.model.ReservationState;
import dev.fuzegate.domain.adapter.AdapterSupport;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Executor caps, the published overshoot bound and the pilot ceilings (ADR-0011). */
@Tag("INV-07")
class BudgetBoundsTest {

  static final ActionId ACTION = new ActionId("act-1");
  static final Instant NOW = SampleContracts.T0;

  static ExecutorCaps.Covered covered(ReservationState state) {
    return new ExecutorCaps.Covered(
        ACTION, state, 3, NOW.plusSeconds(60), Optional.of(new Money(2_500, "USD")), 1, 1, true);
  }

  static ExecutorCaps.Attempt attempt(int n, long minor, long records, long recipients) {
    return new ExecutorCaps.Attempt(
        ACTION, n, Optional.of(new Money(minor, "USD")), records, recipients, true);
  }

  @Test
  @Tag("AT-BUD-01")
  void theExecutorNeedsEveryApplicableCapToHold() {
    ExecutorCaps.Covered held = covered(ReservationState.HELD);
    assertThat(ExecutorCaps.check(held, attempt(1, 2_500, 1, 1), NOW)).isEmpty();
    assertThat(ExecutorCaps.check(held, attempt(3, 2_500, 1, 1), NOW)).isEmpty();
    // Retry limit, wall time, amount, records, recipients, irreversibility.
    assertThat(ExecutorCaps.check(held, attempt(4, 2_500, 1, 1), NOW))
        .contains(BudgetRejection.RETRY_LIMIT);
    assertThat(ExecutorCaps.check(held, attempt(1, 2_500, 1, 1), NOW.plusSeconds(60)))
        .contains(BudgetRejection.TASK_TIME_EXCEEDED);
    assertThat(ExecutorCaps.check(held, attempt(1, 2_501, 1, 1), NOW))
        .contains(BudgetRejection.TASK_LIMIT_EXCEEDED);
    assertThat(ExecutorCaps.check(held, attempt(1, 2_500, 2, 1), NOW))
        .contains(BudgetRejection.TASK_LIMIT_EXCEEDED);
    assertThat(ExecutorCaps.check(held, attempt(1, 2_500, 1, 2), NOW))
        .contains(BudgetRejection.TASK_LIMIT_EXCEEDED);
    ExecutorCaps.Covered reversibleOnly =
        new ExecutorCaps.Covered(
            ACTION, ReservationState.HELD, 3, NOW.plusSeconds(60), held.spend(), 1, 1, false);
    assertThat(ExecutorCaps.check(reversibleOnly, attempt(1, 2_500, 1, 1), NOW))
        .contains(BudgetRejection.TASK_LIMIT_EXCEEDED);
    assertThat(
            ExecutorCaps.check(
                held,
                new ExecutorCaps.Attempt(ACTION, 1, Optional.of(new Money(100, "EUR")), 1, 1, true),
                NOW))
        .contains(BudgetRejection.CURRENCY_MISMATCH);
    // Only this action's HELD reservation covers an attempt: never an UNKNOWN hold or another's.
    for (ReservationState state :
        List.of(
            ReservationState.HELD_UNKNOWN, ReservationState.SETTLED, ReservationState.RELEASED)) {
      assertThat(ExecutorCaps.check(covered(state), attempt(1, 2_500, 1, 1), NOW))
          .as(state.name())
          .contains(BudgetRejection.ACTION_NOT_READY);
    }
    assertThat(
            ExecutorCaps.check(
                held,
                new ExecutorCaps.Attempt(new ActionId("act-2"), 1, held.spend(), 1, 1, true),
                NOW))
        .contains(BudgetRejection.ACTION_NOT_READY);
  }

  @Test
  @Tag("AT-BUD-06")
  void theOvershootBoundIsDerivedOrTheOperationIsDenied() {
    AdapterSupport exact =
        new AdapterSupport(
            ReservationPlannerTest.PAYMENTS,
            ReservationPlannerTest.SUPPORT.operation(),
            ReservationPlannerTest.SUPPORT.conditionalWrite(),
            ReservationPlannerTest.SUPPORT.idempotency(),
            ReservationPlannerTest.SUPPORT.keyRetention(),
            ReservationPlannerTest.SUPPORT.receipts(),
            ReservationPlannerTest.SUPPORT.lookup(),
            ReservationPlannerTest.SUPPORT.cancellation(),
            ReservationPlannerTest.SUPPORT.maxEffect(),
            true);
    AdapterSupport refusalMayCharge =
        new AdapterSupport(
            exact.adapter(),
            exact.operation(),
            exact.conditionalWrite(),
            exact.idempotency(),
            exact.keyRetention(),
            exact.receipts(),
            exact.lookup(),
            exact.cancellation(),
            exact.maxEffect(),
            false);
    assertThat(OvershootBound.beyondLimit(exact, ReservationPlannerTest.COST, 8))
        .isEqualTo(OptionalLong.of(0));
    assertThat(OvershootBound.beyondLimit(refusalMayCharge, ReservationPlannerTest.COST, 8))
        .isEmpty();
    assertThat(
            OvershootBound.beyondLimit(
                exact,
                new CostDeclaration(
                    exact.adapter(),
                    exact.operation(),
                    CostDeclaration.CostBasis.METERED_UNBOUNDED,
                    Duration.ofMinutes(10)),
                8))
        .isEmpty();
    // A daily limit admits up to two limits in a rolling day that crosses midnight.
    assertThat(OvershootBound.withinSpan(100_000, BudgetPeriod.DAY, Duration.ofDays(1)))
        .isEqualTo(200_000);
    assertThat(OvershootBound.withinSpan(15_000, BudgetPeriod.CUMULATIVE, Duration.ofDays(30)))
        .isEqualTo(15_000);
    assertThatThrownBy(
            () -> OvershootBound.withinSpan(Long.MAX_VALUE, BudgetPeriod.DAY, Duration.ofDays(1)))
        .isInstanceOf(ArithmeticException.class);
    // An exact cost with a metering delay is a contradiction and cannot even be declared.
    assertThatThrownBy(
            () ->
                new CostDeclaration(
                    exact.adapter(),
                    exact.operation(),
                    CostDeclaration.CostBasis.EXACT_REQUESTED_AMOUNT,
                    Duration.ofSeconds(1)))
        .isInstanceOf(ContractViolation.class);
  }

  @Test
  void thePilotCeilingsAreConservativeAndWellFormed() {
    List<BudgetPolicy> policies = PilotBudget.policies("USD");
    assertThat(
            policies.stream()
                .filter(
                    p ->
                        p.dimension() == ReservationDimension.TASK
                            && p.unit() == QuantityUnit.MONEY_MINOR_UNITS)
                .map(BudgetPolicy::limit))
        .containsExactly(15_000L); // company per-task cap 150.00
    assertThat(
            policies.stream()
                .filter(
                    p ->
                        p.dimension() == ReservationDimension.TENANT
                            && p.unit() == QuantityUnit.MONEY_MINOR_UNITS)
                .map(p -> p.period() + ":" + p.limit()))
        .containsExactly("DAY:100000"); // tenant daily cap 1,000.00
    // Concurrency and every task or lineage limit is cumulative: nothing about a task renews.
    assertThat(policies)
        .filteredOn(
            p ->
                p.unit() == QuantityUnit.IN_FLIGHT
                    || p.dimension() == ReservationDimension.TASK
                    || p.dimension() == ReservationDimension.ROOT_LINEAGE
                    || p.dimension() == ReservationDimension.RUN)
        .allMatch(p -> p.period() == BudgetPeriod.CUMULATIVE);
    assertThatThrownBy(
            () ->
                new BudgetPolicy(
                    ReservationDimension.TASK,
                    QuantityUnit.EFFECTS,
                    Optional.empty(),
                    BudgetPeriod.DAY,
                    3))
        .isInstanceOf(ContractViolation.class);
    assertThatThrownBy(
            () ->
                new BudgetPolicy(
                    ReservationDimension.TENANT,
                    QuantityUnit.MONEY_MINOR_UNITS,
                    Optional.empty(),
                    BudgetPeriod.DAY,
                    3))
        .isInstanceOf(ContractViolation.class);
  }
}
