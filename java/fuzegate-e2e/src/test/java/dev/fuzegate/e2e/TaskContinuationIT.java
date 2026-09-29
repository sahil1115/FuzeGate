package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.action.ActionStore;
import dev.fuzegate.broker.action.ExecutorPort;
import dev.fuzegate.broker.action.Reconciler;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.approval.ControlRejectedException;
import dev.fuzegate.domain.adapter.PaymentsDeclarations;
import dev.fuzegate.domain.approval.ApprovalRejection;
import dev.fuzegate.domain.execution.RefundServices;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 10 task lifecycle and trusted continuation: only ACTIVE tasks start effects; completion
 * needs trusted evidence or an authorized human; completion and expiry block new effects without
 * erasing outstanding UNKNOWN work, which trusted reconciliation continues; a resume needs trusted
 * authorization and fresh state and never revives old grants; holds of invalidated, uncommitted
 * actions are released promptly while holds of possibly sent effects are kept (C2 R4).
 */
@Tag("TINV-13")
@Tag("AT-TASK-12")
class TaskContinuationIT {

  private TransactionHarness t;
  private ProviderProxy proxy;

  @AfterEach
  void close() throws Exception {
    if (proxy != null) {
      proxy.close();
    }
    if (t != null) {
      t.close();
    }
  }

  private ActionId approved(String order, long minor) throws SQLException {
    RefundTransaction.Outcome proposed = t.propose(order, minor);
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    return action;
  }

  private static ApprovalRejection rejection(Runnable call) {
    try {
      call.run();
    } catch (ControlRejectedException e) {
      return e.rejection();
    }
    throw new AssertionError("not refused");
  }

  /**
   * A human completes the task while one refund is UNKNOWN: new effects are denied, the task's
   * reconciliation status stays OUTSTANDING with the hold kept, and the reconciler (service
   * authority, not the agent) still resolves the outstanding effect afterwards.
   */
  @Test
  @Tag("TASK-08")
  @Tag("AT-TASK-29")
  @Tag("AT-TASK-30")
  void completionBlocksNewEffectsWhileReconciliationContinues() throws Exception {
    t = new TransactionHarness("p10_complete");
    List<String> orders = t.orders(2, 10_000);
    TaskContract task = t.task(orders);
    proxy = new ProviderProxy(t.h.world.p.provider.baseUrl());
    proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
    t.executor.dispatcher =
        t.h.dispatcher(
            DispatchHarness.EXECUTOR,
            proxy.baseUrl(),
            t.h.credentials(t.h.credentialFile),
            null,
            Clock.systemUTC());
    ActionId unknown = approved(orders.get(0), 2_000);
    t.transaction.advance(unknown);
    assertThat(t.state(unknown)).isEqualTo("UNKNOWN");
    t.settlement.settleDue(10);

    t.admin()
        .transition(
            DispatchHarness.alice(),
            task.taskId().value(),
            TaskLifecycleState.COMPLETED,
            "P10_DONE");
    Map<String, Object> status = t.taskStatus(task);
    assertThat(status.get("lifecycle_state")).isEqualTo("COMPLETED");
    assertThat(status.get("accepts_new_effects")).isEqualTo(false);
    assertThat(status.get("reconciliation_status")).isEqualTo("OUTSTANDING");
    assertThat(((Number) status.get("unknown")).longValue()).isEqualTo(1);
    assertThat(t.reservation(unknown)).isEqualTo("HELD_UNKNOWN");

    RefundTransaction.Outcome denied = t.propose(orders.get(1), 1_000);
    assertThat(denied.status()).isEqualTo(403);
    assertThat(denied.error()).contains("TASK_NOT_ACTIVE");
    assertThat(t.providerRefunds(orders.get(1))).isEmpty();
    assertThat(
            rejection(
                () ->
                    t.admin()
                        .transition(
                            DispatchHarness.alice(),
                            task.taskId().value(),
                            TaskLifecycleState.PAUSED,
                            "P10_REOPEN")))
        .as("a terminal task cannot be reopened")
        .isEqualTo(ApprovalRejection.CONFLICT);

    assertThat(t.reconciler.sweep(10)).containsExactly(Reconciler.Result.RECONCILED_SUCCEEDED);
    t.settlement.settleDue(10);
    assertThat(t.reservation(unknown)).isEqualTo("SETTLED");
    assertThat(t.taskStatus(task).get("reconciliation_status")).isEqualTo("SETTLED");
    assertThat(t.taskStatus(task).get("lifecycle_state")).isEqualTo("COMPLETED");
    assertThat(t.providerRefunds(orders.get(0))).hasSize(1);
  }

  /**
   * Completion from structured trusted evidence: a registered trusted workflow completes the task
   * only once the side-effect ledger confirms a refund for every order its conditions name.
   */
  @Test
  @Tag("AT-TASK-15")
  void completionNeedsConfirmedEvidenceForEveryCondition() throws Exception {
    t = new TransactionHarness("p10_evidence");
    String order = t.orders(1, 10_000).get(0);
    TaskContract task = t.task(List.of(order), Duration.ofDays(1), true);
    var workflow = t.workflow();
    assertThat(rejection(() -> t.admin().completeFromEvidence(workflow, task.taskId().value())))
        .as("no confirmed refund yet")
        .isEqualTo(ApprovalRejection.CONFLICT);

    ActionId action = approved(order, 1_000);
    t.transaction.advance(action);
    assertThat(t.state(action)).isEqualTo("SUCCEEDED");
    assertThat(rejection(() -> t.admin().completeFromEvidence(workflow, task.taskId().value())))
        .as("the effect is not settled in the ledger yet")
        .isEqualTo(ApprovalRejection.CONFLICT);
    t.settlement.settleDue(10);
    t.admin().completeFromEvidence(workflow, task.taskId().value());
    assertThat(t.taskStatus(task).get("lifecycle_state")).isEqualTo("COMPLETED");
    assertThat(
            t.h.world.query(
                "select actor_type, reason_code from fuzegate.task_lifecycle_events"
                    + " where task_id = ? and to_state = 'COMPLETED'",
                task.taskId().value()))
        .singleElement()
        .satisfies(
            r -> {
              assertThat(r.get("actor_type")).isEqualTo("TRUSTED_WORKFLOW");
              assertThat(r.get("reason_code")).isEqualTo("COMPLETION_EVIDENCE");
            });
    assertThat(t.propose(order, 500).status()).isEqualTo(403);
  }

  /**
   * Expiry by the trusted clock voids the approved, uncommitted action: it never reserves or
   * commits, and the grant does not survive.
   */
  @Test
  @Tag("TASK-08")
  void expiryVoidsApprovedButUncommittedWork() throws Exception {
    t = new TransactionHarness("p10_expiry");
    String order = t.orders(1, 10_000).get(0);
    TaskContract task = t.task(List.of(order), Duration.ofSeconds(20), false);
    ActionId action = approved(order, 1_000);
    String approvalId = t.store.latestApproval(action).orElseThrow().approvalId();
    Instant expiry = task.validity().expiresAt();
    while (Instant.now().isBefore(expiry.plusMillis(500))) {
      Thread.sleep(250);
    }
    assertThat(t.admin().expireDue(10)).isGreaterThanOrEqualTo(1);
    assertThat(t.taskStatus(task).get("lifecycle_state")).isEqualTo("EXPIRED");
    t.transaction.advance(action);
    assertThat(t.state(action)).isIn("DENIED", "CANCELLED");
    assertThat(t.reservation(action)).isIn("NONE", "RELEASED");
    assertThat(t.outboxEntries(action)).isZero();
    Map<String, Object> grant = t.h.grantOf(approvalId).orElse(Map.of());
    assertThat(grant.get("consumed_by_intent_id")).isNull();
    assertThat(t.providerRefunds(order)).isEmpty();
    assertThat(t.propose(order, 500).error()).contains("TASK_NOT_ACTIVE");
  }

  /**
   * A pause voids the approved action's grant; resuming needs a trusted resumption review with
   * fresh validation and publishes a new generation, and the old grant never revives: the old
   * action stays stopped and new work needs a new exact-action approval.
   */
  @Test
  @Tag("AT-TASK-13")
  @Tag("TASK-05")
  void resumeNeedsTrustedReviewAndNeverRevivesOldGrants() throws Exception {
    t = new TransactionHarness("p10_resume");
    t.aliceActivates();
    List<String> orders = t.orders(2, 10_000);
    TaskContract task = t.task(orders, Duration.ofDays(1), false);
    ActionId old = approved(orders.get(0), 1_000);
    String oldApproval = t.store.latestApproval(old).orElseThrow().approvalId();

    t.pause(task);
    t.transaction.advance(old);
    assertThat(t.state(old)).isIn("DENIED", "CANCELLED");
    assertThat(t.resume(task)).isEqualTo("ACTIVE");
    assertThat(((Number) t.taskStatus(task).get("lifecycle_generation")).longValue())
        .isGreaterThan(2);

    assertThat(t.transaction.advance(old)).isEqualTo(RefundTransaction.Step.NOTHING_TO_DO);
    assertThat(t.state(old)).isIn("DENIED", "CANCELLED");
    Map<String, Object> oldGrant = t.h.grantOf(oldApproval).orElse(Map.of());
    assertThat(oldGrant.get("consumed_by_intent_id")).isNull();
    assertThat(t.providerRefunds(orders.get(0))).isEmpty();

    // New work under the new generation needs its own approval.
    RefundTransaction.Outcome fresh = t.propose(orders.get(1), 1_000);
    assertThat(fresh.status()).isEqualTo(202);
    ActionId next = fresh.action().orElseThrow();
    assertThat(t.state(next)).isEqualTo("AWAITING_APPROVAL");
    assertThat(t.store.latestApproval(next).orElseThrow().approvalId()).isNotEqualTo(oldApproval);
    assertThat(t.approve(next).statusCode()).isEqualTo(200);
    t.transaction.advance(next);
    assertThat(t.state(next)).isEqualTo("SUCCEEDED");
    assertThat(t.providerRefunds(orders.get(1))).hasSize(1);
  }

  /**
   * C2 observation R4: holds of invalidated actions that never committed are released at once
   * (READY cancelled; RESERVED cancelled with its hold released), while an UNKNOWN effect keeps its
   * full hold through the same task change.
   */
  @Test
  @Tag("AT-BUD-03")
  @Tag("AT-TASK-25")
  void invalidatedUncommittedHoldsAreReleasedWhileUnknownHoldsAreKept() throws Exception {
    t = new TransactionHarness("p10_r4");
    List<String> orders = t.orders(3, 10_000);
    TaskContract task = t.task(orders);

    // An UNKNOWN effect (reply lost).
    proxy = new ProviderProxy(t.h.world.p.provider.baseUrl());
    proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
    var direct = t.executor.dispatcher;
    t.executor.dispatcher =
        t.h.dispatcher(
            DispatchHarness.EXECUTOR,
            proxy.baseUrl(),
            t.h.credentials(t.h.credentialFile),
            null,
            Clock.systemUTC());
    ActionId unknown = approved(orders.get(0), 1_000);
    t.transaction.advance(unknown);
    t.settlement.settleDue(10);
    assertThat(t.reservation(unknown)).isEqualTo("HELD_UNKNOWN");
    t.executor.dispatcher = direct;

    // A READY action (interrupted before its reservation).
    ActionId ready = approved(orders.get(1), 1_000);
    int base = t.executor.resolutions.get();
    t.executor.beforeResolve =
        n -> {
          if (n == base + 2) {
            t.executor.down = true;
          }
        };
    t.transaction.advance(ready);
    t.executor.beforeResolve = n -> {};
    t.executor.down = false;
    assertThat(t.state(ready)).isEqualTo("READY");

    // A RESERVED action (interrupted after its reservation, before the commit).
    ActionId reserved = approved(orders.get(2), 1_000);
    int base2 = t.executor.resolutions.get();
    t.executor.beforeResolve =
        n -> {
          if (n == base2 + 2) {
            t.executor.down = true;
          }
        };
    t.transaction.advance(reserved);
    t.executor.beforeResolve = n -> {};
    t.executor.down = false;
    assertThat(t.state(reserved)).isEqualTo("READY");
    ResolvedAction resolved = t.store.resolvedAction(reserved).orElseThrow();
    ExecutorPort.Resolution fresh =
        t.executor.resolve(
            new RefundServices.ResolutionRequest(
                resolved.identity().tenant(),
                resolved.task().taskId(),
                resolved.task().contractVersion(),
                dev.fuzegate.contracts.model.Environment.SANDBOX,
                (dev.fuzegate.contracts.action.RefundCreateArguments) resolved.arguments()));
    assertThat(
            t.ledger.reserve(
                new JdbcBudgetLedger.ReservationRequest(
                    resolved,
                    PaymentsDeclarations.SUPPORT,
                    PaymentsDeclarations.COST,
                    Optional.of(((ExecutorPort.Resolved) fresh).refund().snapshot().recipient()))))
        .isInstanceOf(JdbcBudgetLedger.Reserved.class);
    assertThat(t.state(reserved)).isEqualTo("RESERVED");

    assertThat(t.stale.sweep(10)).as("nothing ended yet").isZero();
    t.pause(task);
    assertThat(t.stale.sweep(10)).isEqualTo(2);
    assertThat(t.state(ready)).isEqualTo("CANCELLED");
    assertThat(t.state(reserved)).isEqualTo("CANCELLED");
    assertThat(t.reservation(reserved)).isEqualTo("RELEASED");
    assertThat(t.state(unknown)).isEqualTo("UNKNOWN");
    assertThat(t.reservation(unknown)).isEqualTo("HELD_UNKNOWN");
    assertThat(t.outboxEntries(ready) + t.outboxEntries(reserved)).isZero();
    assertThat(t.providerRefunds(orders.get(1))).isEmpty();
    assertThat(t.providerRefunds(orders.get(2))).isEmpty();
    assertThat(
            t.h.world.query(
                "select reason_code from fuzegate.action_state_history where action_id = ?"
                    + " and to_state = 'CANCELLED'",
                reserved.value()))
        .singleElement()
        .satisfies(r -> assertThat((String) r.get("reason_code")).startsWith("AUTHORITY_ENDED_"));
  }

  /**
   * C2 observation R4, the task check alone: when a task's validity window ends before the trusted
   * clock has expired it, the approved grant is still unrevoked, yet the sweeper cancels the
   * uncommitted action because the task no longer permits new effects.
   */
  @Test
  @Tag("AT-BUD-03")
  @Tag("TINV-12")
  void anUncommittedActionIsCancelledWhenItsTaskWindowEndsBeforeExpiryRuns() throws Exception {
    t = new TransactionHarness("p10_window");
    String order = t.orders(1, 10_000).get(0);
    TaskContract task = t.task(List.of(order), Duration.ofSeconds(20), false);
    ActionId ready = approved(order, 1_000);
    int base = t.executor.resolutions.get();
    t.executor.beforeResolve =
        n -> {
          if (n == base + 2) {
            t.executor.down = true;
          }
        };
    t.transaction.advance(ready);
    t.executor.beforeResolve = n -> {};
    t.executor.down = false;
    assertThat(t.state(ready)).isEqualTo("READY");
    assertThat(t.stale.sweep(10)).isZero();

    Instant expiry = task.validity().expiresAt();
    while (Instant.now().isBefore(expiry.plusMillis(500))) {
      Thread.sleep(250);
    }
    assertThat(t.taskStatus(task).get("lifecycle_state")).isEqualTo("ACTIVE");
    ActionStore.ApprovalRow approval = t.store.latestApproval(ready).orElseThrow();
    assertThat(approval.status()).isEqualTo("APPROVED");
    assertThat(approval.revoked()).isFalse();
    assertThat(t.stale.sweep(10)).isEqualTo(1);
    assertThat(t.state(ready)).isEqualTo("CANCELLED");
    assertThat(
            t.h.world.query(
                "select reason_code from fuzegate.action_state_history where action_id = ?"
                    + " and to_state = 'CANCELLED'",
                ready.value()))
        .singleElement()
        .satisfies(
            r -> assertThat(r.get("reason_code")).isEqualTo("AUTHORITY_ENDED_TASK_NOT_ACTIVE"));
    assertThat(t.providerRefunds(order)).isEmpty();
  }

  /**
   * C2 observation R4: a committed intent the executor refuses permanently (here: the tenant was
   * halted after the commit) is parked and abandoned by the next recovery pass, releasing its hold
   * without waiting for claim retries, and nothing reaches the provider.
   */
  @Test
  @Tag("AT-INTENT-03")
  @Tag("GNG-07")
  void aPermanentlyRefusedIntentIsAbandonedPromptly() throws Exception {
    t = new TransactionHarness("p10_parked");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionId action = approved(order, 1_000);
    t.executor.dispatchDown = true;
    t.transaction.advance(action);
    t.executor.dispatchDown = false;
    assertThat(t.state(action)).isEqualTo("INTENT_COMMITTED");

    t.halt();
    t.executor.dispatcher.dispatchDue(10);
    assertThat(t.state(action)).isEqualTo("INTENT_COMMITTED");
    t.reconciler.sweep(10);
    assertThat(t.state(action)).isEqualTo("CANCELLED");
    assertThat(t.reservation(action)).isEqualTo("RELEASED");
    assertThat(
            t.h
                .world
                .query(
                    "select status, claims from fuzegate.dispatch_outbox where action_id = ?",
                    action.value())
                .get(0))
        .containsEntry("status", "ABANDONED");
    assertThat(t.providerRefunds(order)).isEmpty();
  }
}
