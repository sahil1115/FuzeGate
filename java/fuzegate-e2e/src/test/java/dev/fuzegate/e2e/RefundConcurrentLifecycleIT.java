package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.kill.JdbcKillLiveness;
import dev.fuzegate.executor.kill.KillLiveness;
import dev.fuzegate.testing.DbRole;
import java.sql.SQLException;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * LUW-P2 repair verification A: the concurrent lifecycle that {@code AT-P2-03b} does not cover.
 * {@code AT-P2-03b} races two reservations through the ledger only. Here two approved refunds for
 * one order, owned by two different tasks and two different runs, both go through the real {@link
 * RefundTransaction#advance}: the winner is held inside its dispatch (after its reservation and
 * intent are committed, before any provider contact) so that its reservation is genuinely
 * unresolved, and the contender is advanced meanwhile on the same database. The contender must end
 * terminally DENIED with {@code TARGET_REFUND_UNRESOLVED} and own nothing.
 */
@Tag("LUW-P2")
class RefundConcurrentLifecycleIT {

  private static final String RUN_B = "run-p2-contender";

  private TransactionHarness t;

  @AfterEach
  void close() throws Exception {
    if (t != null) {
      t.close();
    }
  }

  private ActionId approved(AuthenticatedRun run, String order, long minor) throws SQLException {
    RefundTransaction.Outcome proposed =
        t.transaction.propose(
            run, TransactionHarness.proposal(order, minor, "idem-" + UUID.randomUUID()));
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.state(action)).isEqualTo("AWAITING_APPROVAL");
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    return action;
  }

  private long count(String sql, ActionId action) throws SQLException {
    return t.h.world.single(sql, action.value());
  }

  private long activeClaims(ActionId action) throws SQLException {
    return count(
        "select count(*) from fuzegate.refund_target_claims where action_id = ?"
            + " and released_at is null",
        action);
  }

  /**
   * AT-P2-03c: two approved same-order refunds from two tasks through the real broker transaction.
   * While the winner's reservation is unresolved (intent committed, held in its dispatch, nothing
   * sent), the contender reaches its reservation and is terminally denied with nothing held or
   * sent, and the agent sees only the generic code. Releasing the winner completes exactly one
   * refund, and settlement then releases its claims.
   */
  @Test
  @Tag("AT-P2-03c")
  @Tag("AT-BUD-01")
  void aContenderFromAnotherTaskIsTerminallyDeniedWhileTheWinnersReservationIsUnresolved()
      throws Exception {
    t = new TransactionHarness("p2_03c");
    String order = t.orders(1, 10_000).get(0);
    TaskContract taskWinner = t.task(List.of(order));
    TaskContract taskContender = t.task(List.of(order));
    // Both tasks were bound to the harness run; the contender's task is moved to its own run so the
    // two requests come from two different tasks and runs.
    t.h.run(RUN_B);
    t.h.world.owner(
        "update fuzegate.task_bindings set revoked_at = now() where task_id = ? and run_id = ?",
        taskContender.taskId().value(),
        DispatchHarness.RUN);
    t.h.bind(taskContender, RUN_B);

    // The winner's dispatch is held at its first kill-liveness check: reservation HELD, intent
    // committed, provider untouched.
    CountDownLatch atDispatch = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    java.util.concurrent.atomic.AtomicBoolean held =
        new java.util.concurrent.atomic.AtomicBoolean();
    KillLiveness database = new JdbcKillLiveness(t.h.world.dataSource(DbRole.EXECUTOR));
    KillLiveness gate =
        tenant -> {
          if (held.compareAndSet(false, true)) {
            atDispatch.countDown();
            try {
              if (!release.await(60, TimeUnit.SECONDS)) {
                return new KillLiveness.Unavailable("TEST_GATE_NOT_RELEASED");
              }
            } catch (InterruptedException e) {
              Thread.currentThread().interrupt();
              return new KillLiveness.Unavailable("TEST_GATE_INTERRUPTED");
            }
          }
          return database.current(tenant);
        };
    t.executor.dispatcher =
        t.h.dispatcher(
            DispatchHarness.EXECUTOR,
            t.h.world.p.provider.baseUrl(),
            t.h.credentials(t.h.credentialFile),
            gate,
            Clock.systemUTC());

    ActionId winner = approved(TransactionHarness.run(), order, 2_000);
    ActionId contender = approved(TransactionHarness.run(RUN_B), order, 1_500);
    assertThat(activeClaims(winner)).as("pending approvals own no claim").isZero();
    assertThat(activeClaims(contender)).isZero();

    ExecutorService pool = Executors.newSingleThreadExecutor();
    try {
      Future<RefundTransaction.Step> winning = pool.submit(() -> t.transaction.advance(winner));
      assertThat(atDispatch.await(60, TimeUnit.SECONDS))
          .as("the winner reached its dispatch")
          .isTrue();
      assertThat(winning.isDone()).as("the winner is still inside its transaction").isFalse();
      assertThat(t.reservation(winner)).isEqualTo("HELD");
      assertThat(activeClaims(winner)).as("the winner owns exactly two claims").isEqualTo(2);
      assertThat(
              count("select count(*) from fuzegate.execution_intents where action_id = ?", winner))
          .isEqualTo(1);
      assertThat(t.providerRefunds(order)).as("nothing sent yet").isEmpty();
      assertThat(t.state(winner)).isNotIn("READY", "DENIED", "SUCCEEDED", "UNKNOWN", "CANCELLED");
      assertThat(t.h.world.accountSum(taskWinner, "MONEY_MINOR_UNITS", "reserved_amount"))
          .isEqualTo(2_000);

      // The contender, from another task and run, reaches its reservation meanwhile; no provider
      // effect is possible for it (the executor refuses new dispatches while it is advanced).
      t.executor.dispatchDown = true;
      RefundTransaction.Step step = t.transaction.advance(contender);
      t.executor.dispatchDown = false;

      assertThat(step).isEqualTo(RefundTransaction.Step.DENIED);
      assertThat(winning.isDone()).as("the winner was not disturbed").isFalse();
      assertThat(t.state(contender)).isEqualTo("DENIED");
      assertThat(
              (String)
                  t.h
                      .world
                      .query(
                          "select reason_code from fuzegate.action_state_history where action_id = ?"
                              + " and to_state = 'DENIED' order by seq desc",
                          contender.value())
                      .get(0)
                      .get("reason_code"))
          .isEqualTo("TARGET_REFUND_UNRESOLVED");
      assertThat(t.reservation(contender)).as("no reservation").isEqualTo("NONE");
      assertThat(
              count(
                  "select count(*) from fuzegate.refund_target_claims where action_id = ?",
                  contender))
          .as("no claim, active or released")
          .isZero();
      assertThat(
              count(
                  "select count(*) from fuzegate.side_effect_ledger where action_id = ?",
                  contender))
          .as("no charge entry")
          .isZero();
      assertThat(
              count(
                  "select count(*) from fuzegate.execution_intents where action_id = ?", contender))
          .as("no intent")
          .isZero();
      assertThat(
              count(
                  "select count(*) from fuzegate.execution_attempts where action_id = ?",
                  contender))
          .as("no attempt")
          .isZero();
      assertThat(t.outboxEntries(contender)).as("no outbox entry").isZero();
      assertThat(t.h.world.accountSum(taskContender, "MONEY_MINOR_UNITS", "reserved_amount"))
          .as("no budget held for the contender")
          .isZero();
      assertThat(t.h.world.accountSum(taskContender, "MONEY_MINOR_UNITS", "consumed_amount"))
          .isZero();
      // The winner is still exactly as it was.
      assertThat(t.reservation(winner)).isEqualTo("HELD");
      assertThat(activeClaims(winner)).isEqualTo(2);
      assertThat(t.providerRefunds(order)).isEmpty();
      // The agent's own poll (as the contender's run) exposes only the generic code.
      ActionStatusView view =
          t.statuses.status(TransactionHarness.run(RUN_B), contender).orElseThrow();
      assertThat(view.reasonCode()).contains("ACTION_DENIED");
      assertThat(view.toString())
          .doesNotContain(winner.value())
          .doesNotContain("TARGET_REFUND_UNRESOLVED");

      // Release the winner: exactly one refund happens, and settlement releases its claims.
      release.countDown();
      assertThat(winning.get(60, TimeUnit.SECONDS)).isNotEqualTo(RefundTransaction.Step.DENIED);
    } finally {
      release.countDown();
      pool.shutdownNow();
    }
    assertThat(t.state(winner)).isEqualTo("SUCCEEDED");
    assertThat(t.providerRefunds(order)).as("exactly one refund").hasSize(1);
    assertThat(t.state(contender)).as("still terminal").isEqualTo("DENIED");
    assertThat(t.h.world.accountSum(taskContender, "MONEY_MINOR_UNITS", "consumed_amount"))
        .isZero();
    assertThat(activeClaims(winner)).as("claims persist until settlement").isEqualTo(2);
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(activeClaims(winner)).isZero();
    Map<String, Object> released =
        t.h
            .world
            .query(
                "select count(*) as n from fuzegate.refund_target_claims where action_id = ?"
                    + " and release_reason = 'SETTLED'",
                winner.value())
            .get(0);
    assertThat(((Number) released.get("n")).longValue()).isEqualTo(2);
    assertThat(
            count(
                "select count(*) from fuzegate.refund_target_claims where action_id = ?",
                contender))
        .isZero();
  }
}
