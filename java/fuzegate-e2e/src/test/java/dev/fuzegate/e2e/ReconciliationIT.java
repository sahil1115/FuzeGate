package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.action.Reconciler;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.action.Settlement;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.ReleaseStatus;
import dev.fuzegate.contracts.task.TaskContract;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 10: uncertain outcomes are reconciled by the committed downstream key through the
 * credential-owning executor, never resent; upper-bound holds stay while uncertainty remains; a
 * settled success whose response cannot be released stays SUCCEEDED with the response withheld. The
 * synthetic provider's own records are the independent oracle for every effect.
 */
@Tag("FS-08")
@Tag("PX-07")
class ReconciliationIT {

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

  /** An approved refund dispatched through a fault proxy in the given mode. */
  private ActionId dispatchedThrough(ProviderProxy.Mode mode, ActionProposal proposal)
      throws Exception {
    proxy = new ProviderProxy(t.h.world.p.provider.baseUrl());
    proxy.writes = mode;
    t.executor.dispatcher =
        t.h.dispatcher(
            DispatchHarness.EXECUTOR,
            proxy.baseUrl(),
            t.h.credentials(t.h.credentialFile),
            null,
            Clock.systemUTC());
    return approvedAndAdvanced(proposal);
  }

  private ActionId approvedAndAdvanced(ActionProposal proposal) throws SQLException {
    RefundTransaction.Outcome proposed = t.transaction.propose(TransactionHarness.run(), proposal);
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    assertThat(t.transaction.advance(action)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    return action;
  }

  private static ActionProposal proposal(String order, long minor) {
    return TransactionHarness.proposal(order, minor, "idem-" + UUID.randomUUID());
  }

  /**
   * Acceptance: a timeout after submission (the provider made the refund, the reply was lost) is
   * UNKNOWN until reconciled; the hold stays at its upper bound; a retry returns the existing
   * action and never resends; reconciliation finds the effect by key and settles it once.
   */
  @Test
  @Tag("AT-RECON-01")
  @Tag("AT-BUD-03")
  void aLostReplyIsUnknownUntilReconciledAsTheProvidersOneRefund() throws Exception {
    t = new TransactionHarness("p10_recon_reply");
    String order = t.orders(1, 10_000).get(0);
    TaskContract task = t.task(List.of(order));
    ActionProposal proposal = proposal(order, 3_000);
    ActionId action = dispatchedThrough(ProviderProxy.Mode.DROP_RESPONSE, proposal);

    assertThat(t.state(action)).isEqualTo("UNKNOWN");
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(action)).isEqualTo("HELD_UNKNOWN");
    assertThat(t.status(action).orElseThrow().reasonCode()).contains("OUTCOME_UNKNOWN");
    Map<String, Object> before = t.taskStatus(task);
    assertThat(before.get("reconciliation_status")).isEqualTo("OUTSTANDING");
    assertThat(((Number) before.get("unknown")).longValue()).isEqualTo(1);

    // A retry and a continuation do nothing: the ambiguous effect is never resent.
    RefundTransaction.Outcome retry = t.transaction.propose(TransactionHarness.run(), proposal);
    assertThat(retry.status()).isEqualTo(200);
    assertThat(retry.action()).contains(action);
    assertThat(t.transaction.advance(action)).isEqualTo(RefundTransaction.Step.NOTHING_TO_DO);
    assertThat(t.executor.dispatches.get()).isEqualTo(1);
    assertThat(proxy.seen().stream().filter(l -> l.contains("POST")).count()).isEqualTo(1);

    List<Reconciler.Result> results = t.reconciler.sweep(10);
    assertThat(results).containsExactly(Reconciler.Result.RECONCILED_SUCCEEDED);
    assertThat(t.state(action)).isEqualTo("RECONCILED");
    assertThat(t.reconciler.sweep(10)).as("reconciliation is idempotent").isEmpty();
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(action)).isEqualTo("SETTLED");
    assertThat(t.settlement.releaseDue(10)).isEqualTo(1);
    ActionStatusView done = t.status(action).orElseThrow();
    assertThat(done.releaseStatus()).isEqualTo(ReleaseStatus.RELEASED);
    assertThat(done.result().orElseThrow().refundReference().value())
        .isEqualTo(t.providerRefunds(order).get(0).get("refund_id"));
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(t.taskStatus(task).get("reconciliation_status")).isEqualTo("SETTLED");
    assertThat(
            t.h.world.query(
                "select actor, reason_code from fuzegate.action_state_history where action_id = ?"
                    + " and to_state = 'RECONCILED'",
                action.value()))
        .singleElement()
        .satisfies(
            r -> {
              assertThat(r.get("actor")).isEqualTo("RECONCILER");
              assertThat(r.get("reason_code")).isEqualTo("RECONCILED_SUCCEEDED");
            });
    t.h.assertChainValid(task);
  }

  /**
   * Phase 11, TINV-13: reconciliation continues after an emergency kill, under the broker's own
   * service authority and never the stopped agent's: the kill does not release the UNKNOWN hold or
   * resend anything, and the reconciler still finds the provider's single refund by key and settles
   * it once. New dispatch stays denied.
   */
  @Test
  @Tag("AT-RECON-01")
  @Tag("TINV-13")
  @Tag("AT-TASK-29")
  void reconciliationContinuesAfterAnEmergencyKill() throws Exception {
    t = new TransactionHarness("p11_recon_kill");
    String order = t.orders(1, 10_000).get(0);
    TaskContract task = t.task(List.of(order));
    ActionId action = dispatchedThrough(ProviderProxy.Mode.DROP_RESPONSE, proposal(order, 3_000));
    assertThat(t.state(action)).isEqualTo("UNKNOWN");
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(action)).isEqualTo("HELD_UNKNOWN");

    assertThat(KillPathIT.engage(t.h, "kill-" + UUID.randomUUID(), B2World.TENANT).get("outcome"))
        .isEqualTo("ENGAGED");
    assertThat(t.reservation(action)).isEqualTo("HELD_UNKNOWN");

    assertThat(t.reconciler.sweep(10)).containsExactly(Reconciler.Result.RECONCILED_SUCCEEDED);
    assertThat(t.state(action)).isEqualTo("RECONCILED");
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(action)).isEqualTo("SETTLED");
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(proxy.seen().stream().filter(l -> l.contains("POST")).count()).isEqualTo(1);
    assertThat(t.taskStatus(task).get("reconciliation_status")).isEqualTo("SETTLED");
  }

  /**
   * A request lost before the provider saw it: the absence is not conclusive until no request can
   * still start executing (the fence time, the send window the provider enforces as the request
   * deadline, and a skew margin); only then is it FAILED_NO_EFFECT and the hold released.
   */
  @Test
  @Tag("AT-RECON-01")
  void aLostRequestIsNoEffectOnlyAfterTheSendWindowHasClosed() throws Exception {
    t = new TransactionHarness("p10_recon_request");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionId action = dispatchedThrough(ProviderProxy.Mode.DROP_REQUEST, proposal(order, 3_000));
    assertThat(t.state(action)).isEqualTo("UNKNOWN");
    assertThat(t.providerRefunds(order)).isEmpty();

    assertThat(t.reconciler.sweep(10)).containsExactly(Reconciler.Result.ABSENT_NOT_YET_CONCLUSIVE);
    t.settlement.settleDue(10);
    assertThat(t.reservation(action)).isEqualTo("HELD_UNKNOWN");

    t.reconcilerClock.advance(Duration.ofSeconds(80));
    assertThat(t.reconciler.sweep(10)).containsExactly(Reconciler.Result.RECONCILED_NO_EFFECT);
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(action)).isEqualTo("RELEASED");
    assertThat(t.settlement.releaseDue(10)).isZero();
    assertThat(t.status(action).orElseThrow().releaseStatus())
        .isEqualTo(ReleaseStatus.NOT_APPLICABLE);
    assertThat(t.providerRefunds(order)).isEmpty();
  }

  /**
   * An asynchronous provider job: its id, owner, cancellability and deadline are recorded durably;
   * the action stays UNKNOWN with the full hold until the provider settles the job, then it is
   * reconciled as a success, or as no effect when the job fails.
   */
  @Test
  @Tag("AT-RECON-02")
  void anAsyncJobIsRecordedAndHeldUntilTheProviderSettlesIt() throws Exception {
    t = new TransactionHarness("p10_recon_async");
    List<String> orders = t.orders(2, 10_000);
    TaskContract task = t.task(orders);
    for (int i = 0; i < 2; i++) {
      boolean complete = i == 0;
      String order = orders.get(i);
      t.asyncSettlement(order);
      ActionId action = approvedAndAdvanced(proposal(order, 2_000));
      assertThat(t.state(action)).isEqualTo("UNKNOWN");
      Map<String, Object> job =
          t.h
              .world
              .query(
                  "select job_id, owner_executor, cancellable, deadline, status"
                      + " from fuzegate.provider_jobs where action_id = ?",
                  action.value())
              .get(0);
      assertThat(job.get("owner_executor")).isEqualTo(DispatchHarness.EXECUTOR.value());
      assertThat(job.get("status")).isEqualTo("PENDING");
      assertThat(job.get("cancellable")).isEqualTo(true);
      assertThat(((Timestamp) job.get("deadline")).toInstant()).isAfter(Instant.now());

      assertThat(t.reconciler.sweep(10)).containsExactly(Reconciler.Result.JOB_PENDING);
      t.settlement.settleDue(10);
      assertThat(t.reservation(action)).isEqualTo("HELD_UNKNOWN");
      assertThat(t.status(action).map(ActionStatusView::state)).contains(ActionState.UNKNOWN);

      assertThat(t.h.world.p.settleProviderJob((String) job.get("job_id"), complete))
          .isEqualTo(204);
      assertThat(t.reconciler.sweep(10))
          .containsExactly(
              complete
                  ? Reconciler.Result.RECONCILED_SUCCEEDED
                  : Reconciler.Result.RECONCILED_NO_EFFECT);
      t.settlement.settleDue(10);
      assertThat(t.reservation(action)).isEqualTo(complete ? "SETTLED" : "RELEASED");
      assertThat(
              t.h
                  .world
                  .query(
                      "select status from fuzegate.provider_jobs where action_id = ?",
                      action.value())
                  .get(0)
                  .get("status"))
          .isEqualTo(complete ? "SUCCEEDED" : "FAILED");
    }
    assertThat(t.executor.dispatches.get()).isEqualTo(2);
    assertThat(t.providerRefunds(orders.get(0))).hasSize(1);
    assertThat(t.h.evidenceTypesOfTask(task))
        .contains("PROVIDER_JOB_RECORDED", "PROVIDER_JOB_SUCCEEDED", "PROVIDER_JOB_FAILED");
    t.h.assertChainValid(task);
  }

  /**
   * The provider effect succeeded but the response cannot be released: the action stays SUCCEEDED
   * (settled) with its response WITHHELD, a retry returns the existing action without executing
   * again, and the withheld decision is final here.
   */
  @Test
  @Tag("AT-RECON-03")
  @Tag("AT-TASK-28")
  void aWithheldResponseKeepsTheEffectAndARetryNeverReExecutes() throws Exception {
    t = new TransactionHarness("p10_withheld");
    List<String> orders = t.orders(2, 10_000);
    t.task(orders);
    t.releaseCheck = (action, result) -> Optional.of("OUTPUT_CHECK_FAILED");
    ActionProposal proposal = proposal(orders.get(0), 2_000);
    ActionId action = approvedAndAdvanced(proposal);
    assertThat(t.state(action)).isEqualTo("SUCCEEDED");
    t.settlement.settleDue(10);
    assertThat(t.settlement.releaseDue(10)).isEqualTo(1);

    ActionStatusView view = t.status(action).orElseThrow();
    assertThat(view.state()).isEqualTo(ActionState.SUCCEEDED);
    assertThat(view.releaseStatus()).isEqualTo(ReleaseStatus.WITHHELD);
    assertThat(view.reasonCode()).contains("RESPONSE_WITHHELD");
    assertThat(view.result()).isEmpty();
    assertThat(t.reservation(action)).isEqualTo("SETTLED");
    assertThat(t.settlement.release(action)).contains("ALREADY_WITHHELD");

    t.releaseCheck = Settlement.ReleaseCheck.NONE;
    RefundTransaction.Outcome retry = t.transaction.propose(TransactionHarness.run(), proposal);
    assertThat(retry.status()).isEqualTo(200);
    assertThat(retry.action()).contains(action);
    assertThat(t.status(action).orElseThrow().releaseStatus()).isEqualTo(ReleaseStatus.WITHHELD);
    assertThat(t.executor.dispatches.get()).isEqualTo(1);
    assertThat(t.providerRefunds(orders.get(0))).hasSize(1);

    // A release check that fails is a withheld response, never a released one.
    t.releaseCheck =
        (a, result) -> {
          throw new IllegalStateException("check unavailable");
        };
    ActionId second = approvedAndAdvanced(proposal(orders.get(1), 1_000));
    t.settlement.settleDue(10);
    t.settlement.releaseDue(10);
    assertThat(
            t.h
                .world
                .query(
                    "select release_status, reason_code, result_body from fuzegate.action_responses"
                        + " where action_id = ?",
                    second.value())
                .get(0))
        .containsEntry("release_status", "WITHHELD")
        .containsEntry("reason_code", "RELEASE_CHECK_FAILED")
        .containsEntry("result_body", null);
  }
}
