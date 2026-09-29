package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.e2e.DispatchHarness.Committed;
import dev.fuzegate.e2e.DispatchHarness.Ready;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import dev.fuzegate.testing.DbRole;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 9 component tests on real PostgreSQL, real Cedar processes, the Phase 7 approval service
 * and the synthetic provider: the atomic dispatch-ready commit (attempt and grant claim, intent,
 * grant binding, action transition, outbox entry and their evidence in one transaction), the outbox
 * as the only way to a dispatch, rollback and missing evidence acknowledgement, a fault at every
 * durable commit and transport boundary with its recovery, and the ordering of task changes against
 * commits and fences. Provider effects are counted from the provider's own records.
 */
@Tag("INV-08")
@Tag("AT-INTENT-01")
class DurableIntentIT {

  private DispatchHarness h;
  private final List<AutoCloseable> closing = new ArrayList<>();

  @AfterEach
  void close() throws Exception {
    for (AutoCloseable c : closing) {
      c.close();
    }
    if (h != null) {
      h.close();
    }
  }

  private static DispatchResult.Dispatched dispatched(DispatchResult result) {
    assertThat(result).isInstanceOf(DispatchResult.Dispatched.class);
    return (DispatchResult.Dispatched) result;
  }

  private static DispatchRefusal refusal(DispatchResult result) {
    assertThat(result).isInstanceOf(DispatchResult.Refused.class);
    return ((DispatchResult.Refused) result).reason();
  }

  // ------------------------------------------------------------------------ atomic commit

  @Test
  @Tag("TINV-11")
  @Tag("GNG-05")
  @Tag("AT-EVID-02")
  void theDispatchReadyCommitIsOneTransactionAndTheOutboxIsTheOnlyWayToADispatch()
      throws Exception {
    h = new DispatchHarness("p9_commit", true);
    List<String> orders = h.world.orders(3, 9_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);

    Committed c = h.committed(task, orders.get(0), 4_000, true);
    String intent = c.order().intent().id().value();
    String action = c.actionId();
    // One transaction wrote the attempt and claim, the intent, the grant binding, the action's
    // transition and the outbox entry.
    assertThat(
            h.world.query(
                "select claimed_by from fuzegate.execution_attempts" + " where attempt_id = ?",
                intent))
        .extracting(r -> r.get("claimed_by"))
        .containsExactly("fuzegate_broker");
    assertThat(
            h.world
                .query(
                    "select consumed_by_attempt_id, consumed_by_intent_id"
                        + " from fuzegate.approval_grants where grant_id = ?",
                    c.grant().orElseThrow().value())
                .get(0))
        .containsEntry("consumed_by_attempt_id", intent)
        .containsEntry("consumed_by_intent_id", intent);
    assertThat(h.actionState(action)).isEqualTo("INTENT_COMMITTED");
    Map<String, Object> outbox = h.outbox(intent);
    assertThat(outbox)
        .containsEntry("status", "PENDING")
        .containsEntry("claim_token", 0L)
        .containsEntry(
            "order_digest", Digests.of(DigestDomain.DISPATCH_ORDER, c.order().toJson()).value());
    List<String> commitRecords = h.evidenceTypes(action);
    assertThat(commitRecords)
        .containsSubsequence(
            "GRANT_CLAIMED",
            "INTENT_COMMITTED",
            "GRANT_BOUND_TO_INTENT",
            "ACTION_STATE",
            "OUTBOX_ENQUEUED");
    // The same commit repeated (a lost reply) lands nothing new.
    assertThat(h.commit(c.ready())).isEqualTo(new IntentCommitter.Committed(true));
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.dispatch_outbox where action_id = ?", action))
        .isEqualTo(1);

    // The outbox worker dispatches it once, from durable records alone.
    RefundDispatcher worker = h.dispatcher();
    List<DispatchResult> results = worker.dispatchDue(10);
    assertThat(results).hasSize(1);
    DispatchResult.Dispatched done = dispatched(results.get(0));
    assertThat(done.receipt().outcome()).isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(h.outbox(intent)).containsEntry("status", "DONE").containsEntry("claim_token", 1L);
    assertThat(worker.dispatchDue(10)).isEmpty();
    assertThat(refusal(h.dispatcher().dispatch(c.order())))
        .isEqualTo(DispatchRefusal.ALREADY_DISPATCHED);
    List<Map<String, Object>> refunds = h.refunds(c.orderId());
    assertThat(refunds).hasSize(1);

    // One action id correlates the provider's record (by the committed downstream key), the
    // evidence, the grant and the budget ledger.
    String key = (String) refunds.get(0).get("idempotency_key");
    assertThat(key).isEqualTo(c.prepared().downstream());
    assertThat(h.evidenceField(action, "INTENT_COMMITTED", "provider_idempotency_key"))
        .isEqualTo(key);
    assertThat(
            h.world.query(
                "select action_id from fuzegate.idempotency_records" + " where downstream_key = ?",
                key))
        .extracting(r -> r.get("action_id"))
        .containsExactly(action);
    assertThat(
            h.world.query(
                "select action_id from fuzegate.approval_grants where grant_id = ?",
                c.grant().orElseThrow().value()))
        .extracting(r -> r.get("action_id"))
        .containsExactly(action);
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.side_effect_ledger" + " where action_id = ?",
                action))
        .isEqualTo(1);
    assertThat(h.evidenceTypes(action))
        .containsSubsequence(
            "OUTBOX_CLAIMED", "DISPATCH_FENCED", "ACTION_STATE", "RECEIPT_RECORDED", "OUTBOX_DONE");
    h.assertChainValid(task);
    // Amounts are covered by the forbidden amount fields: a bare number could occur inside a
    // digest.
    h.assertNoSensitiveEvidence(task, List.of(c.orderId(), DispatchHarness.CUSTOMER));

    // The no-approval path: an ALLOW decision, no attempt, no grant.
    Committed allowed = h.committed(task, orders.get(1), 2_000, false);
    assertThat(allowed.grant()).isEmpty();
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.execution_attempts" + " where action_id = ?",
                allowed.actionId()))
        .isZero();
    assertThat(dispatched(h.dispatcher().dispatchDue(10).get(0)).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);

    // The claim-first protocol: a claim that committed before a crash is accepted for the same
    // attempt only; another attempt id is refused and writes nothing.
    Ready claimedFirst = h.ready(task, orders.get(2), 2_000, true);
    assertThat(h.claim(claimedFirst, "att-other-" + claimedFirst.prepared().actionId()))
        .isEqualTo("CLAIMED");
    assertThat(h.commit(claimedFirst)).isEqualTo(new IntentCommitter.Refused("GRANT_CONSUMED"));
    assertThat(h.outboxCount(claimedFirst.prepared().actionId())).isZero();
    assertThat(h.actionState(claimedFirst.prepared().actionId())).isEqualTo("RESERVED");
    h.world.evidence(
        "atomic-commit",
        Map.of(
            "action_id", action,
            "intent_id", intent,
            "commit_records", commitRecords,
            "provider_key", key,
            "provider_refunds", refunds.size()));
  }

  @Test
  @Tag("AT-INTENT-01")
  void aRolledBackCommitLeavesNoDispatchableOutboxRecord() throws Exception {
    h = new DispatchHarness("p9_rollback", true);
    List<String> orders = h.world.orders(3, 9_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    Map<String, Object> evidence = new LinkedHashMap<>();

    // 1. The commit fails at COMMIT (before it lands), 2. the session dies inside the commit
    // function, 3. the task is paused first (a refusal).
    Ready atCommit = h.ready(task, orders.get(0), 2_000, true);
    FaultingDataSource broker =
        new FaultingDataSource("broker-commit", h.world.dataSource(DbRole.BROKER));
    broker.schedule(FaultingDataSource.COMMIT, FaultingDataSource.Action.THROW, 1, 1, "40001");
    assertThat(new IntentCommitter(broker).commit(atCommit.order(), atCommit.grantPayload()))
        .isEqualTo(new IntentCommitter.Refused("COMMIT_FAILED"));

    Ready disconnected = h.ready(task, orders.get(1), 2_000, true);
    FaultingDataSource dying =
        new FaultingDataSource("broker-disconnect", h.world.dataSource(DbRole.BROKER));
    dying.schedule("commit_dispatch_intent", FaultingDataSource.Action.DISCONNECT, 1, 1, null);
    assertThat(new IntentCommitter(dying).commit(disconnected.order(), disconnected.grantPayload()))
        .isInstanceOf(IntentCommitter.Refused.class);

    TaskContract pausedTask = h.task(List.of(orders.get(2)));
    Ready paused = h.ready(pausedTask, orders.get(2), 2_000, false);
    h.pause(pausedTask, h.world.generation(pausedTask) + 1);
    assertThat(h.commit(paused)).isEqualTo(new IntentCommitter.Refused("TASK_NOT_ACTIVE"));

    RefundDispatcher worker = h.dispatcher();
    for (Ready r : List.of(atCommit, disconnected, paused)) {
      String action = r.prepared().actionId();
      String intent = r.order().intent().id().value();
      assertThat(
              h.world.single(
                  "select count(*) from fuzegate.execution_intents" + " where action_id = ?",
                  action))
          .as(action)
          .isZero();
      assertThat(
              h.world.single(
                  "select count(*) from fuzegate.execution_attempts" + " where action_id = ?",
                  action))
          .isZero();
      assertThat(h.outboxCount(action)).isZero();
      assertThat(h.actionState(action)).isEqualTo("RESERVED");
      assertThat(h.world.reservationState(action)).isEqualTo("HELD");
      if (r.grant().isPresent()) {
        assertThat(
                h.world
                    .query(
                        "select consumed_by_attempt_id from fuzegate.approval_grants"
                            + " where grant_id = ?",
                        r.grant().get().value())
                    .get(0)
                    .get("consumed_by_attempt_id"))
            .isNull();
      }
      assertThat(h.evidenceTypes(action)).doesNotContain("INTENT_COMMITTED", "OUTBOX_ENQUEUED");
      long accesses = h.accesses(orderOf(r));
      assertThat(worker.dispatchDue(10)).isEmpty();
      assertThat(refusal(worker.dispatch(r.order())))
          .isEqualTo(DispatchRefusal.PREREQUISITE_MISSING);
      assertThat(h.accesses(orderOf(r))).isEqualTo(accesses);
      assertThat(h.refunds(orderOf(r))).isEmpty();
      evidence.put(action, Map.of("intent", intent, "outbox", 0, "refunds", 0));
    }
    evidence.put("broker_faults", broker.events());
    evidence.put("disconnect_faults", dying.events());

    // A clean retry of a rolled-back commit lands once and dispatches once.
    assertThat(h.commit(atCommit)).isEqualTo(new IntentCommitter.Committed(false));
    assertThat(dispatched(worker.dispatchDue(10).get(0)).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(h.refunds(orderOf(atCommit))).hasSize(1);
    h.assertChainValid(task);
    h.world.evidence("rollback", evidence);
  }

  private static String orderOf(Ready r) {
    return ((dev.fuzegate.contracts.action.RefundCreateArguments) r.prepared().action().arguments())
        .orderId()
        .value();
  }

  @Test
  @Tag("AT-INTENT-02")
  @Tag("FS-04")
  void withoutAnEvidenceAcknowledgementNothingCommitsClaimsOrFences() throws Exception {
    h = new DispatchHarness("p9_journal", true);
    List<String> orders = h.world.orders(2, 9_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    Ready ready = h.ready(task, orders.get(0), 2_000, true);
    String action = ready.prepared().actionId();
    String intent = ready.order().intent().id().value();
    long accesses = h.accesses(orders.get(0));

    // The journal refuses appends: the commit rolls back whole.
    h.journalDown();
    assertThat(h.commit(ready)).isEqualTo(new IntentCommitter.Refused("COMMIT_FAILED"));
    h.journalUp();
    assertThat(h.outboxCount(action)).isZero();
    assertThat(h.actionState(action)).isEqualTo("RESERVED");

    // Committed with the journal up; down again: no claim, so no dispatch.
    assertThat(h.commit(ready)).isEqualTo(new IntentCommitter.Committed(false));
    h.journalDown();
    RefundDispatcher executor = h.dispatcher();
    assertThat(refusal(executor.dispatch(ready.order())))
        .isEqualTo(DispatchRefusal.STORE_UNAVAILABLE);
    assertThat(executor.dispatchDue(10))
        .extracting(r -> ((DispatchResult.Refused) r).reason())
        .containsExactly(DispatchRefusal.STORE_UNAVAILABLE);
    // A claim taken while the journal was up cannot fence without it.
    h.journalUp();
    DispatchHarness.SqlClaim claim = h.sqlClaim(intent, "worker-journal");
    h.journalDown();
    assertThat(h.sqlFenceFails(ready, claim)).isEqualTo("42501");
    h.journalUp();
    assertThat(h.actionState(action)).isEqualTo("INTENT_COMMITTED");
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.executor_dispatches" + " where action_id = ?",
                action))
        .isZero();
    assertThat(h.accesses(orders.get(0))).isEqualTo(accesses);
    assertThat(h.refunds(orders.get(0))).isEmpty();

    // Journal back: the lapsed claim is requeued and dispatched once.
    h.expireLease(intent);
    assertThat(h.recovery().recover(intent)).isEqualTo(DispatchRecovery.Outcome.REQUEUED);
    assertThat(dispatched(executor.dispatchDue(10).get(0)).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(h.refunds(orders.get(0))).hasSize(1);
    h.assertChainValid(task);
    h.world.evidence(
        "journal-down", Map.of("action_id", action, "provider_refunds_while_down", 0, "after", 1));
  }

  // ---------------------------------------------------------------- faults and recovery

  /**
   * AT-INTENT-03: a fault at every durable commit and transport boundary of the dispatch path
   * (DispatchFaultPoint F02..F15; F01 is Checkpoint B2's reservation fault injection) leaves the
   * enumerated durable state, and recovery takes the only allowed step. Where a request may have
   * left, nothing is released or resent and the action is UNKNOWN, never a fabricated outcome.
   */
  @Test
  @Tag("AT-INTENT-03")
  @Tag("ADV-15")
  @Tag("AT-RECON-01")
  void aFaultAtEveryBoundaryLeavesRecoverableAuditableState() throws Exception {
    h = new DispatchHarness("p9_faults", true);
    List<String> orders = h.world.orders(14, 9_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchRecovery recovery = h.recovery();
    Map<String, Object> evidence = new LinkedHashMap<>();
    int next = 0;

    // F02: reserved, never committed; the commit (same intent id) later lands once.
    Ready f02 = h.ready(task, orders.get(next++), 1_000, true);
    assertThat(h.actionState(f02.prepared().actionId())).isEqualTo("RESERVED");
    assertThat(h.commit(f02)).isEqualTo(new IntentCommitter.Committed(false));
    evidence.put("F02", h.snapshot(f02));

    // F05: the commit landed, its reply was lost; repeating it adds nothing.
    Ready f05 = h.ready(task, orders.get(next++), 1_000, true);
    FaultingDataSource lost = new FaultingDataSource("f05", h.world.dataSource(DbRole.BROKER));
    lost.schedule(
        FaultingDataSource.commitOf("commit_dispatch_intent"),
        FaultingDataSource.Action.LOSE_REPLY,
        1,
        1,
        null);
    assertThat(new IntentCommitter(lost).commit(f05.order(), f05.grantPayload()))
        .isEqualTo(new IntentCommitter.Unknown("COMMIT_OUTCOME_UNKNOWN"));
    assertThat(h.commit(f05)).isEqualTo(new IntentCommitter.Committed(true));
    assertThat(h.outboxCount(f05.prepared().actionId())).isEqualTo(1);
    evidence.put("F05", h.snapshot(f05));

    // F06: the claim rolls back; the entry is still claimable, token unchanged.
    Committed f06 = h.committed(task, orders.get(next++), 1_000, true);
    FaultingDataSource claimFault =
        new FaultingDataSource("f06", h.world.dataSource(DbRole.EXECUTOR));
    claimFault.schedule("claim_dispatch_entry", FaultingDataSource.Action.THROW, 1, 1, "08006");
    assertThat(refusal(h.dispatcher(claimFault).dispatch(f06.order())))
        .isEqualTo(DispatchRefusal.STORE_UNAVAILABLE);
    assertThat(h.outbox(f06.order().intent().id().value()))
        .containsEntry("status", "PENDING")
        .containsEntry("claim_token", 0L);
    evidence.put("F06", h.snapshot(f06.ready()));

    // F07: a worker claimed and died before its fence. After the lease the entry is requeued;
    // the dead worker's token can never fence.
    Committed f07 = h.committed(task, orders.get(next++), 1_000, true);
    String f07Intent = f07.order().intent().id().value();
    DispatchHarness.SqlClaim dead = h.sqlClaim(f07Intent, "worker-dead");
    assertThat(recovery.recover(f07Intent)).isEqualTo(DispatchRecovery.Outcome.LEASE_HELD);
    h.expireLease(f07Intent);
    assertThat(recovery.recover(f07Intent)).isEqualTo(DispatchRecovery.Outcome.REQUEUED);
    assertThat(recovery.recover(f07Intent)).isEqualTo(DispatchRecovery.Outcome.STILL_PENDING);
    assertThat(h.sqlFence(f07.ready(), dead)).isEqualTo("CLAIM_STALE");
    assertThat(h.actionState(f07.actionId())).isEqualTo("INTENT_COMMITTED");
    evidence.put("F07", h.snapshot(f07.ready()));

    // F08: the fence rolls back (and the claim cannot be given back): requeued after the lease.
    Committed f08 = h.committed(task, orders.get(next++), 1_000, true);
    FaultingDataSource fenceFault =
        new FaultingDataSource("f08", h.world.dataSource(DbRole.EXECUTOR));
    fenceFault.schedule("fence_executor_dispatch", FaultingDataSource.Action.THROW, 1, 1, "08006");
    fenceFault.schedule("release_dispatch_claim", FaultingDataSource.Action.THROW, 1, 1, "08006");
    assertThat(refusal(h.dispatcher(fenceFault).dispatch(f08.order())))
        .isEqualTo(DispatchRefusal.STORE_UNAVAILABLE);
    assertThat(h.actionState(f08.actionId())).isEqualTo("INTENT_COMMITTED");
    assertThat(h.outbox(f08.order().intent().id().value())).containsEntry("status", "CLAIMED");
    h.expireLease(f08.order().intent().id().value());
    assertThat(recovery.recover(f08.order().intent().id().value()))
        .isEqualTo(DispatchRecovery.Outcome.REQUEUED);
    evidence.put("F08", h.snapshot(f08.ready()));

    // The requeued entries (F02, F05, F06, F07, F08) are dispatched once each by a live worker;
    // the dead worker's old token is refused at the fence.
    RefundDispatcher live = h.dispatcher();
    List<DispatchResult> drained = live.dispatchDue(10);
    assertThat(drained).hasSize(5).allMatch(DispatchResult.Dispatched.class::isInstance);
    assertThat(h.outbox(f07Intent)).containsEntry("claim_token", 2L);
    assertThat(h.sqlFence(f07.ready(), dead)).isEqualTo("ALREADY_DISPATCHED");
    for (Ready r : List.of(f02, f05, f06.ready(), f07.ready(), f08.ready())) {
      assertThat(h.refunds(orderOf(r))).as(orderOf(r)).hasSize(1);
    }

    // F09: the fence landed, its reply was lost. The executor does not send without the
    // acknowledgement; the state cannot tell, so recovery makes it UNKNOWN and holds.
    Committed f09 = h.committed(task, orders.get(next++), 1_000, true);
    FaultingDataSource fenceReply =
        new FaultingDataSource("f09", h.world.dataSource(DbRole.EXECUTOR));
    fenceReply.schedule(
        FaultingDataSource.commitOf("fence_executor_dispatch"),
        FaultingDataSource.Action.LOSE_REPLY,
        1,
        1,
        null);
    assertThat(refusal(h.dispatcher(fenceReply).dispatch(f09.order())))
        .isEqualTo(DispatchRefusal.STORE_UNAVAILABLE);
    assertThat(h.actionState(f09.actionId())).isEqualTo("DISPATCHING");
    // A fenced claim is never given back: whether the request left is recovery's to decide.
    assertThat(h.outbox(f09.order().intent().id().value())).containsEntry("status", "CLAIMED");
    assertThat(h.refunds(f09.orderId())).isEmpty();
    unknownAfterLease(recovery, f09);
    assertThat(h.refunds(f09.orderId())).isEmpty();
    evidence.put("F09", h.snapshot(f09.ready()));

    // F10: fenced by a worker that died before (or while) sending.
    Committed f10 = h.committed(task, orders.get(next++), 1_000, true);
    DispatchHarness.SqlClaim f10Claim = h.sqlClaim(f10.order().intent().id().value(), "worker-f10");
    assertThat(h.sqlFence(f10.ready(), f10Claim)).isEqualTo("FENCED");
    unknownAfterLease(recovery, f10);
    evidence.put("F10", h.snapshot(f10.ready()));

    // F11: sent; the response was lost. The executor records UNKNOWN; nothing is resent.
    Committed f11 = h.committed(task, orders.get(next++), 1_000, true);
    ProviderProxy proxy = new ProviderProxy(h.world.p.provider.baseUrl());
    closing.add(proxy);
    proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
    DispatchResult.Dispatched f11Result =
        dispatched(
            h.dispatcher(
                    DispatchHarness.EXECUTOR,
                    proxy.baseUrl(),
                    h.credentials(h.credentialFile),
                    null,
                    Clock.systemUTC())
                .dispatch(f11.order()));
    assertThat(f11Result.receipt().outcome()).isEqualTo(ExecutionOutcome.UNKNOWN);
    assertThat(h.actionState(f11.actionId())).isEqualTo("UNKNOWN");
    assertThat(h.world.reservationState(f11.actionId())).isEqualTo("HELD");
    assertThat(h.outbox(f11.order().intent().id().value())).containsEntry("status", "DONE");
    assertThat(refusal(live.dispatch(f11.order()))).isEqualTo(DispatchRefusal.ALREADY_DISPATCHED);
    assertThat(recovery.recover(f11.order().intent().id().value()))
        .isEqualTo(DispatchRecovery.Outcome.NOTHING_TO_DO);
    assertThat(h.refunds(f11.orderId())).hasSize(1);
    evidence.put("F11", h.snapshot(f11.ready()));

    // The task's effect ceiling (10) is reached with these; the rest run under a second task.
    TaskContract more = h.task(orders.subList(next, orders.size()));
    // F12: the provider answered; the executor died before its outcome committed.
    Committed f12 = h.committed(more, orders.get(next++), 1_000, true);
    FaultingDataSource outcomeFault =
        new FaultingDataSource("f12", h.world.dataSource(DbRole.EXECUTOR));
    outcomeFault.schedule(
        "record_executor_outcome", FaultingDataSource.Action.THROW, 1, 1, "08006");
    DispatchResult.Dispatched f12Result =
        dispatched(h.dispatcher(outcomeFault).dispatch(f12.order()));
    assertThat(f12Result.recorded()).isFalse();
    assertThat(f12Result.receipt().outcome()).isEqualTo(ExecutionOutcome.UNKNOWN);
    assertThat(h.refunds(f12.orderId())).hasSize(1);
    unknownAfterLease(recovery, f12);
    assertThat(h.refunds(f12.orderId())).hasSize(1);
    evidence.put("F12", h.snapshot(f12.ready()));

    // F13: the outcome landed, its reply was lost: the durable record holds the provider's answer;
    // nothing is fabricated or repeated.
    Committed f13 = h.committed(more, orders.get(next++), 1_000, true);
    FaultingDataSource outcomeReply =
        new FaultingDataSource("f13", h.world.dataSource(DbRole.EXECUTOR));
    outcomeReply.schedule(
        FaultingDataSource.commitOf("record_executor_outcome"),
        FaultingDataSource.Action.LOSE_REPLY,
        1,
        1,
        null);
    DispatchResult.Dispatched f13Result =
        dispatched(h.dispatcher(outcomeReply).dispatch(f13.order()));
    assertThat(f13Result.recorded()).isFalse();
    assertThat(h.actionState(f13.actionId())).isEqualTo("SUCCEEDED");
    assertThat(recovery.recover(f13.order().intent().id().value()))
        .isEqualTo(DispatchRecovery.Outcome.NOTHING_TO_DO);
    assertThat(h.refunds(f13.orderId())).hasSize(1);
    evidence.put("F13", h.snapshot(f13.ready()));

    // F15: recovery landed, its reply was lost: repeating it finds nothing to do.
    Committed f15 = h.committed(more, orders.get(next++), 1_000, true);
    String f15Intent = f15.order().intent().id().value();
    assertThat(h.sqlFence(f15.ready(), h.sqlClaim(f15Intent, "worker-f15"))).isEqualTo("FENCED");
    h.expireLease(f15Intent);
    FaultingDataSource recoveryReply =
        new FaultingDataSource("f15", h.world.dataSource(DbRole.BROKER));
    recoveryReply.schedule(
        FaultingDataSource.commitOf("recover_dispatch"),
        FaultingDataSource.Action.LOSE_REPLY,
        1,
        1,
        null);
    assertThatThrownBy(() -> new DispatchRecovery(recoveryReply).recover(f15Intent))
        .isInstanceOf(SQLException.class);
    assertThat(h.actionState(f15.actionId())).isEqualTo("UNKNOWN");
    assertThat(recovery.recover(f15Intent)).isEqualTo(DispatchRecovery.Outcome.NOTHING_TO_DO);
    evidence.put("F15", h.snapshot(f15.ready()));

    // F14: the task changed after the commit: never fenced, so never sent; cancelled, released.
    Committed f14 = h.committed(more, orders.get(next++), 1_000, true);
    long before = h.accesses(f14.orderId());
    h.pause(more, h.world.generation(more) + 1);
    assertThat(refusal(live.dispatch(f14.order()))).isEqualTo(DispatchRefusal.TASK_NOT_ACTIVE);
    assertThat(recovery.sweep(10))
        .containsEntry(f14.order().intent().id().value(), DispatchRecovery.Outcome.ABANDONED);
    assertThat(h.actionState(f14.actionId())).isEqualTo("CANCELLED");
    assertThat(h.world.reservationState(f14.actionId())).isEqualTo("RELEASED");
    assertThat(refusal(live.dispatch(f14.order()))).isEqualTo(DispatchRefusal.ALREADY_DISPATCHED);
    assertThat(h.accesses(f14.orderId())).isEqualTo(before);
    evidence.put("F14", h.snapshot(f14.ready()));

    // A late outcome after recovery is kept as a receipt; the action stays UNKNOWN.
    assertThat(h.sqlRecordLate(f10, ExecutionOutcome.SUCCEEDED))
        .isEqualTo("RECORDED_AFTER_RECOVERY");
    assertThat(h.actionState(f10.actionId())).isEqualTo("UNKNOWN");
    assertThat(h.world.reservationState(f10.actionId())).isEqualTo("HELD_UNKNOWN");

    // Nothing was ever resent: a final drain and sweep change no provider record.
    Map<String, Integer> refunds = new LinkedHashMap<>();
    for (String order : orders.subList(0, next)) {
      refunds.put(order, h.refunds(order).size());
    }
    assertThat(live.dispatchDue(20)).isEmpty();
    recovery.sweep(20);
    for (String order : orders.subList(0, next)) {
      assertThat(h.refunds(order).size()).as(order).isEqualTo(refunds.get(order));
    }
    h.assertChainValid(task);
    h.assertChainValid(more);
    evidence.put("provider_refunds", refunds);
    h.world.evidence("fault-points", evidence);
  }

  private void unknownAfterLease(DispatchRecovery recovery, Committed c) throws SQLException {
    String intent = c.order().intent().id().value();
    assertThat(recovery.recover(intent))
        .isIn(DispatchRecovery.Outcome.LEASE_HELD, DispatchRecovery.Outcome.MARKED_UNKNOWN);
    h.expireLease(intent);
    DispatchRecovery.Outcome outcome = recovery.recover(intent);
    if (outcome != DispatchRecovery.Outcome.NOTHING_TO_DO) {
      assertThat(outcome).isEqualTo(DispatchRecovery.Outcome.MARKED_UNKNOWN);
    }
    assertThat(h.actionState(c.actionId())).isEqualTo("UNKNOWN");
    assertThat(h.world.reservationState(c.actionId())).isEqualTo("HELD_UNKNOWN");
    assertThat(h.outbox(intent)).containsEntry("status", "DONE");
    assertThat(refusal(h.dispatcher().dispatch(c.order())))
        .isEqualTo(DispatchRefusal.ALREADY_DISPATCHED);
    assertThat(
            h.world
                .query(
                    "select actor, reason_code from fuzegate.action_state_history"
                        + " where action_id = ? and to_state = 'UNKNOWN'",
                    c.actionId())
                .get(0))
        .containsEntry("actor", "RECONCILER")
        .containsEntry("reason_code", "DISPATCH_OUTCOME_LOST");
  }

  // ------------------------------------------------------------------ task-change ordering

  /**
   * AT-TASK-27, TINV-12: a task change and a dispatch commit or fence serialize on the task row.
   * Whichever commits first wins, and the evidence chain records that order: a commit or fence
   * never lands against task state already changed, and an intent committed before a pause is
   * refused at the fence and cancelled without an effect.
   */
  @Test
  @Tag("AT-TASK-27")
  @Tag("TINV-12")
  @Tag("TINV-06")
  void taskChangesAndDispatchCommitsSerializeAtTheTaskRow() throws Exception {
    h = new DispatchHarness("p9_ordering", true);
    List<String> orders = h.world.orders(3, 9_000, DispatchHarness.CUSTOMER);
    ExecutorService pool = Executors.newFixedThreadPool(2);
    Map<String, Object> evidence = new LinkedHashMap<>();
    try {
      // The pause commits first: the commit waits on the task row, then refuses.
      TaskContract first = h.task(List.of(orders.get(0)));
      Ready loses = h.ready(first, orders.get(0), 1_000, true);
      try (Connection pause = h.world.connect(DbRole.MIGRATOR)) {
        pause.setAutoCommit(false);
        h.pauseIn(pause, first, h.world.generation(first) + 1);
        Future<IntentCommitter.Outcome> commit = pool.submit(() -> h.commit(loses));
        h.awaitBlocked();
        assertThat(commit.isDone()).isFalse();
        pause.commit();
        assertThat(commit.get(30, TimeUnit.SECONDS))
            .isEqualTo(new IntentCommitter.Refused("TASK_NOT_ACTIVE"));
      }
      assertThat(h.outboxCount(loses.prepared().actionId())).isZero();
      assertThat(h.evidenceTypesOfTask(first)).endsWith("TASK_PAUSED");
      evidence.put("pause_first", h.evidenceTypesOfTask(first));

      // The commit commits first: the pause waits, then wins against the fence; no effect.
      TaskContract second = h.task(List.of(orders.get(1)));
      Ready wins = h.ready(second, orders.get(1), 1_000, true);
      Future<String> pauseLater;
      try (Connection commit = h.world.connect(DbRole.BROKER)) {
        commit.setAutoCommit(false);
        assertThat(h.commitIn(commit, wins)).isEqualTo("COMMITTED");
        pauseLater =
            pool.submit(
                () -> {
                  h.pause(second, h.world.generation(second) + 1);
                  return "PAUSED";
                });
        h.awaitBlocked();
        assertThat(pauseLater.isDone()).isFalse();
        commit.commit();
      }
      assertThat(pauseLater.get(30, TimeUnit.SECONDS)).isEqualTo("PAUSED");
      List<String> order = h.evidenceTypesOfTask(second);
      assertThat(order).containsSubsequence("INTENT_COMMITTED", "OUTBOX_ENQUEUED", "TASK_PAUSED");
      assertThat(refusal(h.dispatcher().dispatch(wins.order())))
          .isEqualTo(DispatchRefusal.TASK_NOT_ACTIVE);
      assertThat(h.recovery().sweep(10))
          .containsEntry(wins.order().intent().id().value(), DispatchRecovery.Outcome.ABANDONED);
      assertThat(h.refunds(orders.get(1))).isEmpty();
      evidence.put("commit_first", order);

      // The fence commits first: the dispatch is admitted before the pause (the in-flight window,
      // ADR-0013); the pause lands after it and cannot recall it.
      TaskContract third = h.task(List.of(orders.get(2)));
      Committed fenced = h.committed(third, orders.get(2), 1_000, true);
      DispatchHarness.SqlClaim claim =
          h.sqlClaim(fenced.order().intent().id().value(), "worker-order");
      Future<String> pauseAfterFence;
      try (Connection fence = h.world.connect(DbRole.EXECUTOR)) {
        fence.setAutoCommit(false);
        assertThat(h.sqlFenceIn(fence, fenced.ready(), claim)).isEqualTo("FENCED");
        pauseAfterFence =
            pool.submit(
                () -> {
                  h.pause(third, h.world.generation(third) + 1);
                  return "PAUSED";
                });
        h.awaitBlocked();
        fence.commit();
      }
      assertThat(pauseAfterFence.get(30, TimeUnit.SECONDS)).isEqualTo("PAUSED");
      assertThat(h.evidenceTypesOfTask(third))
          .containsSubsequence("DISPATCH_FENCED", "TASK_PAUSED");
      evidence.put("fence_first", h.evidenceTypesOfTask(third));
      for (TaskContract t : List.of(first, second, third)) {
        h.assertChainValid(t);
      }
      h.world.evidence("task-ordering", evidence);
    } finally {
      pool.shutdownNow();
    }
  }
}
