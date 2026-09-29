package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.e2e.DispatchHarness.Committed;
import dev.fuzegate.e2e.DispatchHarness.Pending;
import dev.fuzegate.e2e.DispatchHarness.Ready;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import dev.fuzegate.testing.DbRole;
import java.net.http.HttpResponse;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C2, AT-INTENT-02 and FS-04 across every service at once: while the evidence journal
 * refuses appends, two executor replicas, the named dispatch path, a fence under a held claim, the
 * broker's commit and recovery, a human's approval, narrowing and pause over HTTP, and the
 * supervisor's kill switch all run concurrently. None of them changes any authority or dispatch
 * state of the tenant, the journal gains no record, and the provider receives no request at all.
 * The same holds while the journal is stalled (its ordering lock held) and while stream heads
 * cannot be written. After recovery every action is dispatched exactly once.
 *
 * <p>Phase 11 (Checkpoint C2 observation R2 fixed): the kill path no longer depends on this
 * journal. A kill engaged during the outage (for a second tenant, so the first tenant's actions
 * stay dispatchable afterwards) commits at once and is recorded in the containment journal; its
 * evidence copy lands after the outage.
 */
@Tag("AT-INTENT-02")
@Tag("FS-04")
@Tag("INV-08")
class JournalOutageIT {

  private static final String CUSTOMER = DispatchHarness.CUSTOMER;

  private DispatchHarness h;
  private ControlPlane control;

  @AfterEach
  void close() throws Exception {
    if (control != null) {
      control.close();
    }
    if (h != null) {
      h.close();
    }
  }

  /** Every piece of authority and dispatch state, for before/after comparison. */
  private Map<String, Object> authority() throws SQLException {
    Map<String, Object> s = new LinkedHashMap<>();
    s.put(
        "approvals",
        h.world.query(
            "select approval_id, status from fuzegate.approval_requests order by approval_id"));
    s.put(
        "grants",
        h.world.query(
            "select grant_id, revoked_at, consumed_by_attempt_id, consumed_by_intent_id"
                + " from fuzegate.approval_grants order by grant_id"));
    s.put(
        "tasks",
        h.world.query(
            "select task_id, lifecycle_state, lifecycle_generation, current_contract_version"
                + " from fuzegate.tasks order by task_id"));
    s.put(
        "kill",
        h.world.query(
            "select tenant_id, generation, state from fuzegate.kill_switches where tenant_id = ?",
            B2World.TENANT));
    s.put(
        "policy",
        h.world.query(
            "select revision, bundle_digest from fuzegate.policy_activations order by 1"));
    s.put(
        "outbox",
        h.world.query(
            "select intent_id, status, claim_owner, claim_token from fuzegate.dispatch_outbox"
                + " order by intent_id"));
    s.put("actions", h.world.query("select action_id, state from fuzegate.actions order by 1"));
    s.put(
        "reservations",
        h.world.query("select reservation_id, state from fuzegate.reservations order by 1"));
    s.put("intents", h.world.single("select count(*) from fuzegate.execution_intents"));
    s.put("attempts", h.world.single("select count(*) from fuzegate.execution_attempts"));
    s.put("dispatches", h.world.single("select count(*) from fuzegate.executor_dispatches"));
    return s;
  }

  private long evidenceRecords() throws SQLException {
    return h.world.single("select count(*) from fuzegate.evidence_records");
  }

  private static String describe(Callable<Object> call) {
    try {
      Object result = call.call();
      if (result instanceof HttpResponse<?> r) {
        return "HTTP " + r.statusCode();
      }
      return String.valueOf(result);
    } catch (SQLException e) {
      return "SQLSTATE " + e.getSQLState();
    } catch (Exception e) {
      return "EXCEPTION " + e.getClass().getSimpleName();
    }
  }

  @Test
  @Tag("ADV-15")
  @Tag("AT-ROOT-01")
  void withTheJournalUnavailableNoServiceCreatesAuthorityOrAnEffect() throws Exception {
    h = new DispatchHarness("c2_journal", true);
    control = new ControlPlane(h);
    List<String> orders = h.world.orders(7, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);
    Committed pendingEntry = h.committed(task, orders.get(0), 2_000, true);
    Committed fenceable = h.committed(task, orders.get(1), 2_000, true);
    DispatchHarness.SqlClaim heldClaim =
        h.sqlClaim(fenceable.order().intent().id().value(), "worker-before-outage");
    Committed lapsed = h.committed(task, orders.get(2), 2_000, true);
    h.sqlClaim(lapsed.order().intent().id().value(), "worker-died-before-outage");
    h.expireLease(lapsed.order().intent().id().value());
    Pending undecided = h.pending(task, orders.get(3), 2_000);
    Pending approved = h.pending(task, orders.get(4), 2_000);
    assertThat(control.approve(approved).statusCode()).isEqualTo(200);
    Ready uncommitted = h.ready(approved);
    Ready headFault = h.ready(task, orders.get(5), 2_000, true);
    Ready stalled = h.ready(task, orders.get(6), 2_000, true);

    Map<String, Long> accesses = new LinkedHashMap<>();
    for (String order : orders) {
      accesses.put(order, h.accesses(order));
    }
    long records = evidenceRecords();
    Map<String, Object> before = authority();
    RefundDispatcher a = h.dispatcher();
    RefundDispatcher b = h.dispatcher();
    RefundDispatcher named = h.dispatcher();
    DispatchRecovery recovery = h.recovery();
    Map<String, Callable<Object>> calls = new LinkedHashMap<>();
    calls.put("replica-a.dispatchDue", () -> a.dispatchDue(10));
    calls.put("replica-b.dispatchDue", () -> b.dispatchDue(10));
    calls.put("named.dispatch", () -> named.dispatch(pendingEntry.order()));
    calls.put("fence.held-claim", () -> h.sqlFenceFails(fenceable.ready(), heldClaim));
    calls.put("broker.commit", () -> h.commit(uncommitted));
    calls.put(
        "broker.recover-lapsed", () -> recovery.recover(lapsed.order().intent().id().value()));
    calls.put("human.approve", () -> control.approve(undecided));
    calls.put(
        "human.narrow",
        () -> control.change(DispatchHarness.next(task, orders.subList(1, 7)), "C2 journal"));
    calls.put("human.pause", () -> control.pause(task));
    // Phase 11: a second tenant's kill switch, engaged through the supervisor's kill function.
    h.world.owner(
        "insert into fuzegate.kill_switches (tenant_id, generation, state, reason_code)"
            + " values ('tenant-globex', 0, 'LIVE', 'PROVISIONED') on conflict do nothing");
    calls.put(
        "supervisor.halt",
        () -> {
          try (Connection c = h.world.connect(DbRole.SUPERVISOR);
              PreparedStatement engage =
                  c.prepareStatement(
                      "select outcome from fuzegate.engage_tenant_kill(?, 'tenant-globex',"
                          + " 'op-c2', 'OPERATOR_HALT', now())")) {
            engage.setString(1, "kill-c2-" + java.util.UUID.randomUUID());
            try (var rows = engage.executeQuery()) {
              rows.next();
              return rows.getString(1);
            }
          }
        });

    Map<String, String> during = new LinkedHashMap<>();
    h.journalDown();
    try {
      ExecutorService pool = Executors.newFixedThreadPool(calls.size());
      CyclicBarrier go = new CyclicBarrier(calls.size());
      Map<String, Future<String>> futures = new LinkedHashMap<>();
      for (Map.Entry<String, Callable<Object>> call : calls.entrySet()) {
        futures.put(
            call.getKey(),
            pool.submit(
                () -> {
                  go.await(30, TimeUnit.SECONDS);
                  return describe(call.getValue());
                }));
      }
      for (Map.Entry<String, Future<String>> f : futures.entrySet()) {
        during.put(f.getKey(), f.getValue().get(90, TimeUnit.SECONDS));
      }
      pool.shutdownNow();
      // Nothing moved: no record, no authority or dispatch state, no provider request.
      assertThat(evidenceRecords()).isEqualTo(records);
      assertThat(authority()).isEqualTo(before);
    } finally {
      h.journalUp();
    }
    String storeUnavailable =
        String.valueOf(
            List.of(new DispatchResult.Refused(DispatchRefusal.STORE_UNAVAILABLE, "CLAIM")));
    // A replica either fails to claim (the claim's evidence cannot be written) or, when the other
    // workers hold every due row, skips them all and claims nothing: no replica claims anything.
    for (String replica : List.of("replica-a.dispatchDue", "replica-b.dispatchDue")) {
      assertThat(during.get(replica)).as(replica).isIn(storeUnavailable, "[]");
    }
    assertThat(List.of(during.get("replica-a.dispatchDue"), during.get("replica-b.dispatchDue")))
        .contains(storeUnavailable);
    assertThat(during)
        .containsEntry(
            "named.dispatch",
            String.valueOf(new DispatchResult.Refused(DispatchRefusal.STORE_UNAVAILABLE, "CLAIM")))
        .containsEntry(
            "broker.commit", String.valueOf(new IntentCommitter.Refused("COMMIT_FAILED")));
    assertThat(during.get("fence.held-claim")).isNotEqualTo("FENCED");
    assertThat(during.get("broker.recover-lapsed")).startsWith("SQLSTATE");
    for (String human : List.of("human.approve", "human.narrow", "human.pause")) {
      assertThat(during.get(human)).as(human).startsWith("HTTP ").isNotEqualTo("HTTP 200");
    }
    // Observation C2-R2, fixed in Phase 11: the kill engages while the journal refuses appends.
    assertThat(during.get("supervisor.halt")).isEqualTo("ENGAGED");
    assertThat(
            h.world.query(
                "select state from fuzegate.kill_switches where tenant_id = 'tenant-globex'"))
        .containsExactly(Map.of("state", "HALTED"));
    for (String order : orders) {
      assertThat(h.accesses(order)).as(order).isEqualTo(accesses.get(order));
      assertThat(h.refunds(order)).as(order).isEmpty();
    }

    // Stream heads cannot be written: the same.
    h.world.owner(
        "create trigger zz_test_head_down before update on fuzegate.evidence_streams"
            + " for each row execute function fuzegate.forbid_mutation()");
    try {
      assertThat(h.commit(headFault)).isEqualTo(new IntentCommitter.Refused("COMMIT_FAILED"));
      assertThat(a.dispatchDue(10))
          .containsExactly(new DispatchResult.Refused(DispatchRefusal.STORE_UNAVAILABLE, "CLAIM"));
      assertThat(evidenceRecords()).isEqualTo(records);
    } finally {
      h.world.owner("drop trigger zz_test_head_down on fuzegate.evidence_streams");
    }

    // The journal stalled: a session holds the tenant's evidence ordering lock. A commit waits,
    // invisible, and lands once the lock is released; nothing reaches the provider meanwhile.
    Map<String, Object> stall = new LinkedHashMap<>();
    ExecutorService single = Executors.newSingleThreadExecutor();
    try (Connection holder = h.world.connect(DbRole.EXECUTOR);
        PreparedStatement lock =
            holder.prepareStatement(
                "select pg_advisory_lock(hashtextextended('fuzegate:evidence:' || ?, 0))");
        PreparedStatement unlock =
            holder.prepareStatement(
                "select pg_advisory_unlock(hashtextextended('fuzegate:evidence:' || ?, 0))")) {
      lock.setString(1, B2World.TENANT);
      lock.execute();
      Future<IntentCommitter.Outcome> waiting = single.submit(() -> h.commit(stalled));
      h.awaitBlocked();
      Thread.sleep(1_000);
      assertThat(waiting.isDone()).isFalse();
      assertThat(h.outboxCount(stalled.prepared().actionId())).isZero();
      assertThat(h.accesses(orders.get(6))).isEqualTo(accesses.get(orders.get(6)));
      stall.put("while_locked", "commit waiting, nothing visible");
      unlock.setString(1, B2World.TENANT);
      unlock.execute();
      assertThat(waiting.get(60, TimeUnit.SECONDS)).isEqualTo(new IntentCommitter.Committed(false));
      stall.put("after_unlock", "COMMITTED");
    } finally {
      single.shutdownNow();
    }

    // Recovery: the held and lapsed claims are requeued after their leases, the rest committed;
    // every action is dispatched exactly once.
    h.expireLease(fenceable.order().intent().id().value());
    assertThat(recovery.recover(fenceable.order().intent().id().value()))
        .isEqualTo(DispatchRecovery.Outcome.REQUEUED);
    assertThat(recovery.recover(lapsed.order().intent().id().value()))
        .isEqualTo(DispatchRecovery.Outcome.REQUEUED);
    assertThat(h.commit(uncommitted)).isEqualTo(new IntentCommitter.Committed(false));
    assertThat(h.commit(headFault)).isEqualTo(new IntentCommitter.Committed(false));
    assertThat(control.approve(undecided).statusCode()).isEqualTo(200);
    assertThat(h.commit(h.ready(undecided))).isEqualTo(new IntentCommitter.Committed(false));
    List<DispatchResult> drained = new ArrayList<>(a.dispatchDue(10));
    drained.addAll(b.dispatchDue(10));
    assertThat(drained).hasSize(7).allMatch(DispatchResult.Dispatched.class::isInstance);
    for (String order : orders) {
      assertThat(h.refunds(order)).as(order).hasSize(1);
    }
    h.assertChainValid(task);
    Map<String, Object> evidence = new LinkedHashMap<>();
    evidence.put("during_outage", during);
    evidence.put("evidence_records_before_and_after_outage", records);
    evidence.put("stall", stall);
    evidence.put(
        "provider_refunds_after_recovery", orders.stream().map(o -> h.refunds(o).size()).toList());
    h.world.evidence("journal-outage", evidence);
  }
}
