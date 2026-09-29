package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.broker.intent.DispatchRecovery.Outcome;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.e2e.DispatchHarness.Committed;
import dev.fuzegate.e2e.DispatchHarness.SqlClaim;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C1: the Phase 9 recovery decision (ADR-0014, {@code fuzegate.recover_dispatch}) over
 * the whole bounded state space a crash can leave, on real PostgreSQL with the real atomic commit,
 * claim, fence and outcome functions and the synthetic provider.
 *
 * <p>The space is enumerated, not sampled: approval or not; no claim, a live claim or a lapsed one;
 * fenced or not (only under a claim); no outcome, SUCCEEDED or FAILED_NO_EFFECT recorded (only when
 * fenced); the task paused afterwards or not. That is 36 scenarios, run in an order shuffled with
 * the pinned seed {@value #SEED}. Each recovery is compared with an oracle restated from ADR-0014,
 * run twice (the second run must change nothing), and then every due entry is drained through the
 * real outbox worker: a fenced intent is never sent again, a cancelled one never sent, a requeued
 * one sent at most once, and every task's evidence chain still verifies.
 */
@Tag("AT-INTENT-03")
@Tag("AT-RECON-01")
@Tag("INV-08")
@Tag("TINV-08")
class RecoveryDecisionTableIT {

  static final long SEED = 20260926401L;

  enum Claim {
    NONE,
    LIVE,
    LAPSED
  }

  /**
   * One crash state.
   *
   * @param approval whether the refund needed an approval grant
   * @param claim the outbox claim left behind
   * @param fenced whether the fence committed (only under a claim)
   * @param outcome the executor outcome recorded after the fence, if any
   * @param paused whether the task was paused before recovery
   */
  record Scenario(
      boolean approval,
      Claim claim,
      boolean fenced,
      Optional<ExecutionOutcome> outcome,
      boolean paused) {}

  /**
   * What ADR-0014 allows.
   *
   * @param first the first recovery's outcome
   * @param second the repeated recovery's outcome
   * @param action the action state afterwards
   * @param reservation the reservation state afterwards (empty: not asserted)
   */
  record Expected(Outcome first, Outcome second, String action, Optional<String> reservation) {}

  static List<Scenario> space() {
    List<Scenario> out = new ArrayList<>();
    for (boolean approval : List.of(false, true)) {
      for (boolean paused : List.of(false, true)) {
        out.add(new Scenario(approval, Claim.NONE, false, Optional.empty(), paused));
        for (Claim claim : List.of(Claim.LIVE, Claim.LAPSED)) {
          out.add(new Scenario(approval, claim, false, Optional.empty(), paused));
          for (Optional<ExecutionOutcome> outcome :
              List.of(
                  Optional.<ExecutionOutcome>empty(),
                  Optional.of(ExecutionOutcome.SUCCEEDED),
                  Optional.of(ExecutionOutcome.FAILED_NO_EFFECT))) {
            out.add(new Scenario(approval, claim, true, outcome, paused));
          }
        }
      }
    }
    return out;
  }

  /** The oracle, restated from ADR-0014 section "Recovery". */
  static Expected oracle(Scenario s) {
    if (s.outcome().isPresent()) {
      return new Expected(
          Outcome.NOTHING_TO_DO, Outcome.NOTHING_TO_DO, s.outcome().get().wire(), Optional.empty());
    }
    if (s.claim() == Claim.LIVE) {
      String state = s.fenced() ? "DISPATCHING" : "INTENT_COMMITTED";
      return new Expected(Outcome.LEASE_HELD, Outcome.LEASE_HELD, state, Optional.of("HELD"));
    }
    if (s.fenced()) {
      // May have been sent: UNKNOWN, reservation kept, never resent (whatever happened to the
      // task).
      return new Expected(
          Outcome.MARKED_UNKNOWN, Outcome.NOTHING_TO_DO, "UNKNOWN", Optional.of("HELD_UNKNOWN"));
    }
    if (s.paused()) {
      // Never fenced, so never sent: cancelled, and the reservation released.
      return new Expected(
          Outcome.ABANDONED, Outcome.NOTHING_TO_DO, "CANCELLED", Optional.of("RELEASED"));
    }
    return s.claim() == Claim.NONE
        ? new Expected(
            Outcome.STILL_PENDING, Outcome.STILL_PENDING, "INTENT_COMMITTED", Optional.of("HELD"))
        : new Expected(
            Outcome.REQUEUED, Outcome.STILL_PENDING, "INTENT_COMMITTED", Optional.of("HELD"));
  }

  private DispatchHarness h;

  @AfterEach
  void close() throws Exception {
    if (h != null) {
      h.close();
    }
  }

  @Test
  void everyCrashStateRecoversOnlyAsAdr0014AllowsAndNothingIsResent() throws Exception {
    h = new DispatchHarness("c1_recovery", true);
    List<Scenario> scenarios = space();
    assertThat(scenarios).hasSize(36);
    Collections.shuffle(scenarios, new Random(SEED));
    DispatchRecovery recovery = h.recovery();
    List<Map<String, Object>> table = new ArrayList<>();
    List<TaskContract> tasks = new ArrayList<>();
    Map<Scenario, Committed> committed = new LinkedHashMap<>();
    int n = 0;
    for (Scenario s : scenarios) {
      n++;
      List<String> orders = h.world.orders(1, 9_000, DispatchHarness.CUSTOMER);
      TaskContract task = h.task(orders);
      tasks.add(task);
      Committed c = h.committed(task, orders.get(0), 2_000, s.approval());
      String intent = c.order().intent().id().value();
      Optional<SqlClaim> claim = Optional.empty();
      if (s.claim() != Claim.NONE) {
        claim = Optional.of(h.sqlClaim(intent, "worker-c1-" + n));
        if (s.fenced()) {
          assertThat(h.sqlFence(c.ready(), claim.get())).isEqualTo("FENCED");
        }
        if (s.outcome().isPresent()) {
          assertThat(h.sqlRecordLate(c, s.outcome().get())).startsWith("RECORDED");
        }
        if (s.claim() == Claim.LAPSED) {
          h.expireLease(intent);
        }
      }
      if (s.paused()) {
        h.pause(task, h.world.generation(task) + 1);
      }
      Expected expected = oracle(s);
      Outcome first = recovery.recover(intent);
      Outcome second = recovery.recover(intent);
      String action = h.actionState(c.actionId());
      String reservation = h.world.reservationState(c.actionId());
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("scenario", s.toString());
      row.put("first", first.name());
      row.put("second", second.name());
      row.put("action", action);
      row.put("reservation", reservation);
      table.add(row);
      assertThat(first).as("first recovery of %s", s).isEqualTo(expected.first());
      assertThat(second).as("repeated recovery of %s", s).isEqualTo(expected.second());
      assertThat(action).as("action of %s", s).isEqualTo(expected.action());
      expected
          .reservation()
          .ifPresent(r -> assertThat(reservation).as("reservation of %s", s).isEqualTo(r));
      if (s.fenced()) {
        assertThat(reservation)
            .as("an uncertain effect never releases, %s", s)
            .isNotEqualTo("RELEASED");
      }
      if (expected.first() == Outcome.REQUEUED) {
        // The dead worker's claim can never fence after the requeue.
        assertThat(h.sqlFence(c.ready(), claim.orElseThrow())).isNotEqualTo("FENCED");
      }
      committed.put(s, c);
    }

    // Drain every due entry through the real worker, twice.
    h.dispatcher().dispatchDue(100);
    h.dispatcher().dispatchDue(100);
    for (Map.Entry<Scenario, Committed> e : committed.entrySet()) {
      Scenario s = e.getKey();
      int refunds = h.refunds(e.getValue().orderId()).size();
      Outcome first = oracle(s).first();
      if (s.fenced() || first == Outcome.ABANDONED) {
        assertThat(refunds).as("never sent again: %s", s).isZero();
      } else if (first == Outcome.STILL_PENDING || first == Outcome.REQUEUED) {
        assertThat(refunds).as("sent exactly once: %s", s).isEqualTo(1);
      } else {
        assertThat(refunds).as("at most once: %s", s).isLessThanOrEqualTo(1);
      }
    }
    for (TaskContract task : tasks) {
      h.assertChainValid(task);
    }
    h.world.evidence(
        "c1-recovery-table", Map.of("seed", SEED, "scenarios", table.size(), "table", table));
  }
}
