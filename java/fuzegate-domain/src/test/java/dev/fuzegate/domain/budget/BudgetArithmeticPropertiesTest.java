package dev.fuzegate.domain.budget;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResolvedDestination;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.model.ReservationState;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLineage;
import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.IntRange;
import net.jqwik.api.constraints.LongRange;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint B1: budget arithmetic, currency, fan-out, recipient and persistence properties of the
 * reservation planner and the executor caps, each against an oracle restated from ADR-0011 rather
 * than from the implementation. Seeds are pinned so every run is reproducible; jqwik reports the
 * shrunk minimal failing input with the seed on failure.
 */
@Tag("AT-BUD-01")
@Tag("AT-BUD-04")
@Tag("AT-BUD-05")
@Tag("AT-TASK-16")
@Tag("INV-07")
@Tag("TINV-08")
class BudgetArithmeticPropertiesTest {

  private static final long PER_CALL_MAX = 10_000; // the payments adapter's declared maximum

  /** A refund with the given amount, recipient declaration and identity. */
  private static ResolvedAction refund(
      TaskContract contract, String run, Money amount, long records, long maxRecipients) {
    ActionIdentity identity =
        new ActionIdentity(
            SampleContracts.TENANT,
            SampleContracts.INITIATOR,
            SampleContracts.WORKLOAD,
            new RunId(run),
            Optional.empty(),
            List.of());
    return new ResolvedAction(
        new ActionId("act-prop-1"),
        new RequestId("req-1"),
        new IdempotencyKey("idem-1"),
        SampleContracts.ZERO_DIGEST,
        identity,
        new TaskBindingRef(
            contract.taskId(), contract.contractVersion(), contract.contractDigest()),
        ReservationPlannerTest.PAYMENTS,
        new RefundCreateArguments(new ResourceId("order-A-1"), amount, RefundReason.DAMAGED),
        List.of(
            new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")),
            new ResourceRef(ResourceKind.PAYMENT, new ResourceId("pay-A-1"))),
        Optional.of(
            new ResolvedDestination(
                new DestinationId("dest-synthetic-payments"), DestinationClass.PAYMENT_PROVIDER)),
        List.of(Capability.SPEND_MONEY),
        List.of(DataClass.PAYMENT),
        new EffectEstimate(
            Optional.of(amount), records, maxRecipients, 0, Reversibility.IRREVERSIBLE, true),
        SampleContracts.T0);
  }

  private static TaskContract contract(long version, TaskCeilings ceilings) {
    return ReservationPlannerTest.contract(
        version, ceilings, new TaskLineage(Optional.empty(), SampleContracts.TASK_A));
  }

  private static TaskCeilings ceilings(Money total, Optional<Money> single) {
    return new TaskCeilings(Optional.of(total), single, 3, 3, 2, 3, 2, 3_600);
  }

  private static Optional<BudgetRejection> rejection(ReservationPlanner.Planning planning) {
    return planning instanceof ReservationPlanner.Rejected r
        ? Optional.of(r.reason())
        : Optional.empty();
  }

  @Provide
  Arbitrary<Long> amounts() {
    return Arbitraries.oneOf(
        Arbitraries.of(1L, 2L, 4_999L, 5_000L, 9_999L, 10_000L, 10_001L, 15_000L, 15_001L),
        Arbitraries.of(Types.MAX_SAFE - 1, Types.MAX_SAFE, (long) Integer.MAX_VALUE + 1),
        Arbitraries.longs().between(1, 20_000),
        Arbitraries.longs().between(1, Types.MAX_SAFE));
  }

  @Provide
  Arbitrary<Long> ceilings() {
    return Arbitraries.oneOf(
        Arbitraries.of(0L, 1L, 9_999L, 10_000L, 15_000L, Types.MAX_SAFE),
        Arbitraries.longs().between(0, 20_000),
        Arbitraries.longs().between(0, Types.MAX_SAFE));
  }

  @Provide
  Arbitrary<String> currencies() {
    return Arbitraries.of("USD", "EUR", "JPY");
  }

  /**
   * Money: a refund is reserved for exactly its amount on every money line, or refused with the
   * first applicable reason: no safe cost bound (other currency than the provider's maximum, or
   * above it), a currency different from the task ceiling's, or an amount above the task's total or
   * single ceiling. Nothing is rounded, wrapped or silently converted.
   */
  @Property(tries = 3000, seed = "20260925101")
  void aRefundReservesExactlyItsAmountOrIsRefusedForTheFirstApplicableReason(
      @ForAll("amounts") long minor,
      @ForAll("currencies") String currency,
      @ForAll("currencies") String ceilingCurrency,
      @ForAll("ceilings") long total,
      @ForAll("ceilings") long single,
      @ForAll boolean hasSingle) {
    Money amount = new Money(minor, currency);
    Optional<Money> singleCeiling =
        hasSingle
            ? Optional.of(new Money(Math.min(single, total), ceilingCurrency))
            : Optional.empty();
    TaskContract contract = contract(1, ceilings(new Money(total, ceilingCurrency), singleCeiling));
    ReservationPlanner.Planning planning =
        ReservationPlanner.plan(
            refund(contract, "run-1", amount, 1, 1),
            contract,
            ReservationPlannerTest.SUPPORT,
            ReservationPlannerTest.COST,
            ReservationPlannerTest.RECIPIENT);

    Optional<BudgetRejection> expected;
    if (!currency.equals("USD") || minor > PER_CALL_MAX) {
      expected = Optional.of(BudgetRejection.NO_SAFE_COST_BOUND);
    } else if (!ceilingCurrency.equals(currency)) {
      expected = Optional.of(BudgetRejection.CURRENCY_MISMATCH);
    } else if (minor > total || singleCeiling.map(s -> minor > s.minorUnits()).orElse(false)) {
      expected = Optional.of(BudgetRejection.TASK_LIMIT_EXCEEDED);
    } else {
      expected = Optional.empty();
    }
    assertThat(rejection(planning)).isEqualTo(expected);
    if (expected.isEmpty()) {
      ReservationPlan plan = ((ReservationPlanner.Planned) planning).plan();
      List<BudgetLine> money =
          plan.lines().stream().filter(l -> l.unit() == QuantityUnit.MONEY_MINOR_UNITS).toList();
      // Tenant, user, destination, task and root lineage are all charged the exact amount.
      assertThat(money).hasSize(5);
      assertThat(money).allSatisfy(l -> assertThat(l.amount()).isEqualTo(minor));
      assertThat(money).allSatisfy(l -> assertThat(l.currency()).contains(currency));
      assertThat(money)
          .filteredOn(
              l ->
                  l.dimension() == ReservationDimension.TASK
                      || l.dimension() == ReservationDimension.ROOT_LINEAGE)
          .allSatisfy(l -> assertThat(l.taskCeiling()).isEqualTo(OptionalLong.of(total)));
      assertThat(plan.spend()).contains(amount);
    }
  }

  /**
   * Recipients and fan-out: an action reaching more records than the adapter allows, declaring more
   * than one recipient, or naming a recipient it does not declare is refused as fan-out; a money
   * movement without a trusted recipient reference is refused as unresolved (B1-D2); a planned
   * refund counts exactly one recipient on the task and on the root lineage.
   */
  @Property(tries = 1000, seed = "20260925102")
  void recipientsAreCountedExactlyAsDeclaredOrTheActionIsRefused(
      @ForAll @LongRange(min = 0, max = 3) long records,
      @ForAll @LongRange(min = 0, max = 3) long declaredRecipients,
      @ForAll boolean recipientPresent) {
    TaskContract contract = ReservationPlannerTest.contract();
    Optional<ExternalRef> recipient =
        recipientPresent ? ReservationPlannerTest.RECIPIENT : Optional.empty();
    ReservationPlanner.Planning planning =
        ReservationPlanner.plan(
            refund(contract, "run-1", new Money(100, "USD"), records, declaredRecipients),
            contract,
            ReservationPlannerTest.SUPPORT,
            ReservationPlannerTest.COST,
            recipient);
    Optional<BudgetRejection> expected;
    if (records > 1 || declaredRecipients > 1 || (recipientPresent && declaredRecipients == 0)) {
      expected = Optional.of(BudgetRejection.FAN_OUT_EXCEEDED);
    } else if (!recipientPresent) {
      expected = Optional.of(BudgetRejection.RECIPIENT_UNRESOLVED);
    } else {
      expected = Optional.empty();
    }
    assertThat(rejection(planning)).isEqualTo(expected);
    if (expected.isEmpty()) {
      ReservationPlan plan = ((ReservationPlanner.Planned) planning).plan();
      assertThat(plan.lines())
          .filteredOn(l -> l.unit() == QuantityUnit.RECIPIENTS)
          .extracting(BudgetLine::dimension, BudgetLine::amount)
          .containsExactlyInAnyOrder(
              org.assertj.core.groups.Tuple.tuple(ReservationDimension.TASK, 1L),
              org.assertj.core.groups.Tuple.tuple(ReservationDimension.ROOT_LINEAGE, 1L));
      assertThat(plan.recipient()).isPresent();
    }
  }

  /**
   * Persistence (TINV-08, AT-TASK-16): the task and root-lineage lines of an action do not depend
   * on the run, the contract version or the retry; only run lines follow the run.
   */
  @Property(tries = 500, seed = "20260925103")
  void taskAndLineageLinesNeverDependOnRunOrVersion(
      @ForAll("runs") String runA,
      @ForAll("runs") String runB,
      @ForAll @LongRange(min = 1, max = 1_000) long versionA,
      @ForAll @LongRange(min = 1, max = 1_000) long versionB) {
    TaskContract a = contract(versionA, ReservationPlannerTest.CEILINGS);
    TaskContract b = contract(versionB, ReservationPlannerTest.CEILINGS);
    ReservationPlan planA = planned(a, runA);
    ReservationPlan planB = planned(b, runB);
    assertThat(lineageLines(planA)).isEqualTo(lineageLines(planB));
    assertThat(lineageLines(planA))
        .allSatisfy(l -> assertThat(l.key()).isEqualTo(SampleContracts.TASK_A.value()));
    assertThat(planA.lines())
        .filteredOn(l -> l.dimension() == ReservationDimension.RUN)
        .allSatisfy(l -> assertThat(l.key()).isEqualTo(runA));
  }

  @Provide
  Arbitrary<String> runs() {
    return Arbitraries.strings()
        .withCharRange('a', 'z')
        .ofMinLength(1)
        .ofMaxLength(20)
        .map(s -> "run-" + s);
  }

  private static ReservationPlan planned(TaskContract contract, String run) {
    ReservationPlanner.Planning planning =
        ReservationPlanner.plan(
            refund(contract, run, new Money(100, "USD"), 1, 1),
            contract,
            ReservationPlannerTest.SUPPORT,
            ReservationPlannerTest.COST,
            ReservationPlannerTest.RECIPIENT);
    assertThat(planning).isInstanceOf(ReservationPlanner.Planned.class);
    return ((ReservationPlanner.Planned) planning).plan();
  }

  private static List<BudgetLine> lineageLines(ReservationPlan plan) {
    return plan.lines().stream()
        .filter(
            l ->
                l.dimension() == ReservationDimension.TASK
                    || l.dimension() == ReservationDimension.ROOT_LINEAGE)
        .sorted(java.util.Comparator.comparing(BudgetLine::sortKey))
        .toList();
  }

  /**
   * Executor caps: an attempt proceeds only when every cap holds (same action, HELD, within the
   * retry and wall-time limits, the same currency and no more money, records or recipients than
   * reserved, and no irreversible effect that was not reserved); otherwise the first failing cap in
   * that order is reported. Currencies are compared before amounts, so no mismatch throws.
   */
  @Property(tries = 5000, seed = "20260925104")
  void anAttemptProceedsOnlyWhenEveryCapHolds(
      @ForAll boolean sameAction,
      @ForAll("reservationStates") ReservationState state,
      @ForAll @IntRange(min = 1, max = 6) int maxAttempts,
      @ForAll @IntRange(min = 1, max = 8) int attempt,
      @ForAll @LongRange(min = -2, max = 2) long secondsToDeadline,
      @ForAll("optionalMoney") Optional<Money> reservedSpend,
      @ForAll("optionalMoney") Optional<Money> wantedSpend,
      @ForAll @LongRange(min = 0, max = 3) long reservedRecords,
      @ForAll @LongRange(min = 0, max = 3) long records,
      @ForAll @LongRange(min = 0, max = 2) long reservedRecipients,
      @ForAll @LongRange(min = 0, max = 2) long recipients,
      @ForAll boolean reservedIrreversible,
      @ForAll boolean irreversible) {
    Instant now = SampleContracts.T0;
    ExecutorCaps.Covered covered =
        new ExecutorCaps.Covered(
            new ActionId("act-a"),
            state,
            maxAttempts,
            now.plusSeconds(secondsToDeadline),
            reservedSpend,
            reservedRecords,
            reservedRecipients,
            reservedIrreversible);
    ExecutorCaps.Attempt intended =
        new ExecutorCaps.Attempt(
            new ActionId(sameAction ? "act-a" : "act-b"),
            attempt,
            wantedSpend,
            records,
            recipients,
            irreversible);
    List<BudgetRejection> failing = new ArrayList<>();
    if (!sameAction || state != ReservationState.HELD) {
      failing.add(BudgetRejection.ACTION_NOT_READY);
    }
    if (attempt > maxAttempts) {
      failing.add(BudgetRejection.RETRY_LIMIT);
    }
    if (secondsToDeadline <= 0) {
      failing.add(BudgetRejection.TASK_TIME_EXCEEDED);
    }
    if (wantedSpend.isPresent()) {
      if (reservedSpend.isEmpty()) {
        failing.add(BudgetRejection.NO_SAFE_COST_BOUND);
      } else if (!wantedSpend.get().currency().equals(reservedSpend.get().currency())) {
        failing.add(BudgetRejection.CURRENCY_MISMATCH);
      } else if (wantedSpend.get().minorUnits() > reservedSpend.get().minorUnits()) {
        failing.add(BudgetRejection.TASK_LIMIT_EXCEEDED);
      }
    }
    if (records > reservedRecords
        || recipients > reservedRecipients
        || (irreversible && !reservedIrreversible)) {
      failing.add(BudgetRejection.TASK_LIMIT_EXCEEDED);
    }
    assertThat(ExecutorCaps.check(covered, intended, now)).isEqualTo(failing.stream().findFirst());
  }

  @Provide
  Arbitrary<ReservationState> reservationStates() {
    return Arbitraries.of(ReservationState.class);
  }

  @Provide
  Arbitrary<Optional<Money>> optionalMoney() {
    return Arbitraries.oneOf(
        Arbitraries.just(Optional.empty()),
        Arbitraries.of("USD", "EUR")
            .flatMap(
                c ->
                    Arbitraries.oneOf(
                            Arbitraries.of(0L, 1L, 9_999L, 10_000L, Types.MAX_SAFE),
                            Arbitraries.longs().between(0, Types.MAX_SAFE))
                        .map(m -> Optional.of(new Money(m, c)))));
  }

  /**
   * The spend a daily or cumulative limit admits over any span is computed exactly or refused: it
   * never wraps around to a small (permissive) number near the long range.
   */
  @Property(tries = 3000, seed = "20260925105")
  void theSpendBoundOverASpanNeverOverflowsSilently(
      @ForAll("ceilings") long limit,
      @ForAll @LongRange(min = 0, max = 4_000_000_000L) long spanSeconds,
      @ForAll boolean daily) {
    BudgetPeriod period = daily ? BudgetPeriod.DAY : BudgetPeriod.CUMULATIVE;
    Duration span = Duration.ofSeconds(spanSeconds);
    BigInteger exact =
        daily
            ? BigInteger.valueOf(limit)
                .multiply(
                    BigInteger.valueOf(Math.ceilDiv(spanSeconds, 86_400L)).add(BigInteger.ONE))
            : BigInteger.valueOf(limit);
    if (exact.bitLength() < 64) {
      assertThat(OvershootBound.withinSpan(limit, period, span)).isEqualTo(exact.longValueExact());
    } else {
      assertThatThrownBy(() -> OvershootBound.withinSpan(limit, period, span))
          .isInstanceOf(ArithmeticException.class);
    }
  }

  /** A line amount beyond the exact-integer range is refused, never truncated. */
  @Property(tries = 500, seed = "20260925106")
  void aLineAmountBeyondTheSafeIntegerRangeIsRefused(
      @ForAll @LongRange(min = Types.MAX_SAFE + 1, max = Long.MAX_VALUE) long amount) {
    BudgetLine line =
        new BudgetLine(
            ReservationDimension.TASK,
            "task-a",
            QuantityUnit.RECORDS,
            Optional.empty(),
            1,
            OptionalLong.of(1),
            false);
    assertThatThrownBy(() -> line.withAmount(amount))
        .isInstanceOf(dev.fuzegate.contracts.ContractViolation.class);
    assertThatThrownBy(() -> line.withAmount(-amount))
        .isInstanceOf(dev.fuzegate.contracts.ContractViolation.class);
  }
}
