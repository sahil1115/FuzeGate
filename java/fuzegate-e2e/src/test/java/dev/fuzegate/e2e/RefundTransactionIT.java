package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.DecisionId;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.ReleaseStatus;
import dev.fuzegate.contracts.task.TaskContract;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 10: the broker's refund transaction end to end, with the real control plane, the real
 * executor services and dispatcher, real PostgreSQL, real Cedar and the disposable synthetic
 * provider (whose own records are the independent effect oracle). The platform's dispatch guard
 * stays closed in running services; this component test uses its own permit and the explicit
 * test-only kill-state fixture.
 */
@Tag("INV-08")
@Tag("TINV-12")
class RefundTransactionIT {

  private TransactionHarness t;

  @AfterEach
  void close() throws Exception {
    if (t != null) {
      t.close();
    }
  }

  private ActionId pendingRefund(String order, long minor) throws SQLException {
    RefundTransaction.Outcome proposed = t.propose(order, minor);
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.state(action)).isEqualTo("AWAITING_APPROVAL");
    return action;
  }

  private void approve(ActionId action) throws SQLException {
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
  }

  /**
   * Acceptance: an approved refund produces exactly one traceable provider effect, one durable
   * intent and one receipt; the ledger settles it and the bounded result is released. Polling shows
   * the pending state without a grant, and a client retry returns the existing action.
   */
  @Test
  @Tag("AT-INTENT-04")
  @Tag("PX-07")
  @Tag("AT-TASK-28")
  void anApprovedRefundProducesOneTraceableEffectAndReceipt() throws Exception {
    t = new TransactionHarness("p10_happy");
    String order = t.orders(1, 10_000).get(0);
    TaskContract task = t.task(List.of(order));
    ActionProposal proposal =
        TransactionHarness.proposal(order, 2_500, "idem-" + UUID.randomUUID());
    RefundTransaction.Outcome proposed = t.transaction.propose(TransactionHarness.run(), proposal);
    assertThat(proposed.status()).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();

    // Pending: the agent polls; the view never carries a grant, approver or approval id.
    ActionStatusView pending = t.status(action).orElseThrow();
    assertThat(pending.state()).isEqualTo(ActionState.AWAITING_APPROVAL);
    assertThat(pending.reasonCode()).contains("APPROVAL_PENDING");
    String approvalId = t.store.latestApproval(action).orElseThrow().approvalId();
    String json = CanonicalJson.string(pending.toJson());
    assertThat(json).doesNotContain("grant", "signature", approvalId, DispatchHarness.ALICE);
    assertThat(t.transaction.advance(action))
        .isEqualTo(RefundTransaction.Step.WAITING_FOR_APPROVAL);
    assertThat(t.executor.dispatches.get()).isZero();
    assertThat(t.providerRefunds(order)).isEmpty();

    approve(action);
    // Approval alone moves nothing and polling never continues the action.
    for (int i = 0; i < 3; i++) {
      assertThat(t.status(action).orElseThrow().state()).isEqualTo(ActionState.AWAITING_APPROVAL);
    }
    assertThat(t.executor.dispatches.get()).isZero();

    assertThat(t.transaction.advance(action)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(t.state(action)).isEqualTo("SUCCEEDED");
    List<Map<String, Object>> refunds = t.providerRefunds(order);
    assertThat(refunds).hasSize(1);
    assertThat(((Number) refunds.get(0).get("amount_minor")).longValue()).isEqualTo(2_500);
    assertThat(t.outboxEntries(action)).isEqualTo(1);
    assertThat(
            t.h.world.query(
                "select intent_id from fuzegate.execution_intents where action_id = ?",
                action.value()))
        .hasSize(1);
    assertThat(
            t.h.world.query(
                "select outcome, source from fuzegate.outcome_receipts where action_id = ?",
                action.value()))
        .singleElement()
        .satisfies(r -> assertThat(r.get("outcome")).isEqualTo("SUCCEEDED"));
    assertThat(t.h.grantOf(approvalId).orElseThrow().get("consumed_by_intent_id"))
        .isEqualTo("att-1-" + action.value());

    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(action)).isEqualTo("SETTLED");
    assertThat(t.settlement.settleDue(10)).as("settlement is idempotent").isZero();
    assertThat(t.settlement.releaseDue(10)).isEqualTo(1);
    ActionStatusView done = t.status(action).orElseThrow();
    assertThat(done.releaseStatus()).isEqualTo(ReleaseStatus.RELEASED);
    assertThat(done.result().orElseThrow().refundReference().value())
        .isEqualTo(refunds.get(0).get("refund_id"));
    assertThat(done.result().orElseThrow().amount().minorUnits()).isEqualTo(2_500);

    // A client retry with the same key and request returns the existing action; nothing runs.
    int resolutions = t.executor.resolutions.get();
    RefundTransaction.Outcome retry = t.transaction.propose(TransactionHarness.run(), proposal);
    assertThat(retry.status()).isEqualTo(200);
    assertThat(retry.action()).contains(action);
    assertThat(t.executor.resolutions.get()).isEqualTo(resolutions);
    assertThat(t.executor.dispatches.get()).isEqualTo(1);
    assertThat(t.providerRefunds(order)).hasSize(1);
    t.h.assertChainValid(task);
    assertThat(t.h.evidenceTypesOfTask(task))
        .contains(
            "INTENT_COMMITTED", "RECEIPT_RECORDED", "RESERVATION_SETTLED", "RESPONSE_RELEASED");
  }

  /** TASK-03: general refund capability, task for customer A's order only; B's order is denied. */
  @Test
  @Tag("TASK-03")
  @Tag("AT-TASK-12")
  void aTaskForCustomerAsOrderDeniesCustomerBsOrderBelowTheLimit() throws Exception {
    t = new TransactionHarness("p10_task03");
    String orderA = t.orders(1, 10_000).get(0);
    String orderB = t.h.world.orders(1, 10_000, "cust-p10-b").get(0);
    t.task(List.of(orderA));
    RefundTransaction.Outcome denied = t.propose(orderB, 1_000);
    assertThat(denied.status()).isEqualTo(403);
    assertThat(denied.error()).contains("TASK_SCOPE_VIOLATION");
    assertThat(t.state(denied.action().orElseThrow())).isEqualTo("DENIED");
    assertThat(t.reservation(denied.action().orElseThrow())).isEqualTo("NONE");
    assertThat(t.store.latestApproval(denied.action().orElseThrow())).isEmpty();
    assertThat(t.providerRefunds(orderB)).isEmpty();
    assertThat(t.executor.dispatches.get()).isZero();
  }

  /**
   * After approval latency every material check runs again: a halted kill state, a paused task and
   * a changed decision each stop the action before any reservation or intent.
   */
  @Test
  @Tag("AT-APPR-02")
  @Tag("AT-TASK-26")
  @Tag("PX-04")
  void freshChecksAfterApprovalStopTheActionBeforeAnyHoldOrIntent() throws Exception {
    t = new TransactionHarness("p10_fresh");
    List<String> orders = t.orders(2, 10_000);
    TaskContract task = t.task(orders);

    ActionId killed = pendingRefund(orders.get(0), 1_000);
    approve(killed);
    t.halt();
    assertThat(t.transaction.advance(killed)).isEqualTo(RefundTransaction.Step.DENIED);
    assertThat(t.state(killed)).isEqualTo("DENIED");
    assertThat(t.reservation(killed)).isEqualTo("NONE");
    assertThat(t.outboxEntries(killed)).isZero();
    assertThat(t.providerRefunds(orders.get(0))).isEmpty();

    TransactionHarness u = new TransactionHarness("p10_fresh_pause");
    try {
      String order = u.orders(1, 10_000).get(0);
      TaskContract paused = u.task(List.of(order));
      ActionId action = u.propose(order, 1_000).action().orElseThrow();
      assertThat(u.approve(action).statusCode()).isEqualTo(200);
      u.pause(paused);
      u.transaction.advance(action);
      assertThat(u.state(action)).isIn("DENIED", "CANCELLED");
      assertThat(u.outboxEntries(action)).isZero();
      assertThat(u.providerRefunds(order)).isEmpty();
    } finally {
      u.close();
    }
    assertThat(task.taskId()).isNotNull();
  }

  /**
   * C2 observation R1: at intent commit the latest decision's whole security binding (policy,
   * trusted risk revision, action digest, task binding) must equal the approved envelope. A newer
   * decision with another risk revision or policy revision refuses the commit before any write: no
   * grant consumed, no intent, no outbox entry; the hold is released at once (R4).
   */
  @Test
  @Tag("GNG-05")
  @Tag("AT-APPR-02")
  @Tag("ADV-05")
  void aDecisionBindingMismatchAtCommitConsumesNoGrantAndEnqueuesNothing() throws Exception {
    t = new TransactionHarness("p10_r1");
    List<String> orders = t.orders(2, 10_000);
    t.task(orders);
    for (int variant = 0; variant < 2; variant++) {
      String order = orders.get(variant);
      ActionId action = pendingRefund(order, 1_000);
      approve(action);
      String approvalId = t.store.latestApproval(action).orElseThrow().approvalId();
      boolean riskChange = variant == 0;
      AtomicReference<Throwable> hookFailure = new AtomicReference<>();
      int base = t.executor.resolutions.get();
      // The second resolution after approval is reserveAndCommit's: the verified decision has been
      // recorded; a newer decision with another binding lands before the commit reads it.
      t.executor.beforeResolve =
          n -> {
            if (n == base + 2) {
              try {
                Decision latest = t.store.latestDecision(action).orElseThrow();
                t.h.recordDecision(
                    new Decision(
                        new DecisionId("dec-" + UUID.randomUUID()),
                        latest.actionId(),
                        latest.actionDigest(),
                        latest.tenant(),
                        latest.task(),
                        latest.lifecycleGeneration(),
                        latest.outcome(),
                        latest.reasonCodes(),
                        latest.obligations(),
                        riskChange
                            ? latest.policy()
                            : new PolicyRef(
                                latest.policy().bundleDigest(), latest.policy().revision() + 1),
                        riskChange ? latest.riskRevision() + 1 : latest.riskRevision(),
                        Instant.now().plusSeconds(1).truncatedTo(ChronoUnit.MILLIS)));
              } catch (SQLException | RuntimeException e) {
                hookFailure.set(e);
              }
            }
          };
      RefundTransaction.Step step = t.transaction.advance(action);
      t.executor.beforeResolve = n -> {};
      assertThat(hookFailure.get()).isNull();
      assertThat(step).isEqualTo(RefundTransaction.Step.CANCELLED);
      assertThat(t.state(action)).isEqualTo("CANCELLED");
      assertThat(t.reservation(action)).isEqualTo("RELEASED");
      assertThat(t.outboxEntries(action)).isZero();
      Map<String, Object> grant = t.h.grantOf(approvalId).orElseThrow();
      assertThat(grant.get("consumed_by_attempt_id")).isNull();
      assertThat(grant.get("consumed_by_intent_id")).isNull();
      assertThat(
              t.h.world.query(
                  "select reason_code from fuzegate.action_state_history where action_id = ?"
                      + " and to_state = 'CANCELLED'",
                  action.value()))
          .singleElement()
          .satisfies(
              r -> assertThat(r.get("reason_code")).isEqualTo("COMMIT_AUTHORIZATION_MISMATCH"));
      assertThat(t.providerRefunds(order)).isEmpty();
    }
    assertThat(t.executor.dispatches.get()).isZero();
  }

  /**
   * A crash anywhere resumes from durable state: an approved action interrupted after READY, and
   * one interrupted after its intent committed (the broker never reached the executor), each
   * complete exactly once when a fresh worker continues them.
   */
  @Test
  @Tag("AT-INTENT-03")
  @Tag("INV-08")
  void continuationResumesFromDurableStateWithoutDuplicateEffects() throws Exception {
    t = new TransactionHarness("p10_crash");
    List<String> orders = t.orders(2, 10_000);
    t.task(orders);

    // 1. Interrupted between READY and the reservation (the executor went away).
    ActionId ready = pendingRefund(orders.get(0), 1_000);
    approve(ready);
    int base = t.executor.resolutions.get();
    t.executor.beforeResolve =
        n -> {
          if (n == base + 2) {
            t.executor.down = true;
          }
        };
    assertThat(t.transaction.advance(ready)).isEqualTo(RefundTransaction.Step.RETRY_LATER);
    t.executor.beforeResolve = n -> {};
    t.executor.down = false;
    assertThat(t.state(ready)).isEqualTo("READY");

    // 2. Interrupted after the commit, before the executor was asked.
    ActionId committed = pendingRefund(orders.get(1), 1_500);
    approve(committed);
    t.executor.dispatchDown = true;
    assertThat(t.transaction.advance(committed))
        .isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    t.executor.dispatchDown = false;
    assertThat(t.state(committed)).isEqualTo("INTENT_COMMITTED");
    assertThat(t.providerRefunds(orders.get(1))).isEmpty();

    // A fresh worker: the READY action is continued; the committed one is dispatched by the
    // executor's outbox worker (never re-committed or rebuilt).
    assertThat(t.workers.tick(10)).isTrue();
    assertThat(t.state(ready)).isEqualTo("SUCCEEDED");
    assertThat(t.state(committed)).isEqualTo("INTENT_COMMITTED");
    t.executor.dispatcher.dispatchDue(10);
    assertThat(t.state(committed)).isEqualTo("SUCCEEDED");
    assertThat(t.transaction.advance(committed)).isEqualTo(RefundTransaction.Step.NOTHING_TO_DO);
    t.workers.tick(10);
    assertThat(t.reservation(ready)).isEqualTo("SETTLED");
    assertThat(t.reservation(committed)).isEqualTo("SETTLED");
    assertThat(t.providerRefunds(orders.get(0))).hasSize(1);
    assertThat(t.providerRefunds(orders.get(1))).hasSize(1);
    assertThat(t.outboxEntries(ready)).isEqualTo(1);
    assertThat(t.outboxEntries(committed)).isEqualTo(1);
  }

  /** Polling is the proposer's own: another run of the workload cannot see the action. */
  @Test
  @Tag("AT-ROOT-03")
  @Tag("TASK-02")
  void anotherRunCannotPollTheAction() throws Exception {
    t = new TransactionHarness("p10_poll");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionId action = pendingRefund(order, 1_000);
    t.h.run("run-p10-other");
    assertThat(t.statuses.status(TransactionHarness.run("run-p10-other"), action)).isEmpty();
    assertThat(
            t.statuses.status(TransactionHarness.run(), new ActionId("act-" + UUID.randomUUID())))
        .isEmpty();
    assertThat(t.status(action))
        .map(ActionStatusView::state)
        .contains(ActionState.AWAITING_APPROVAL);
    assertThat(Optional.of(t.executor.dispatches.get())).contains(0);
  }
}
