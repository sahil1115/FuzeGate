package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.e2e.DispatchHarness.Pending;
import dev.fuzegate.e2e.DispatchHarness.Ready;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C2, AT-TASK-27 across real workers: a human's task change over HTTP (a narrowing that
 * removes the order, or a pause) races the broker's atomic commit and an executor worker, all
 * against the same task row. The winning transition is read from the task's evidence stream (the
 * commit order) and the provider's records, and must be one of the three documented serial orders:
 *
 * <ul>
 *   <li>CHANGE_FIRST: the commit refuses; nothing committed, nothing sent;
 *   <li>COMMIT_THEN_CHANGE: the intent committed before the change, the executor is refused at the
 *       fence and recovery cancels it; nothing sent;
 *   <li>FENCE_THEN_CHANGE: the fence committed before the change (the documented in-flight window,
 *       ADR-0013): exactly one refund, under the version that authorized it.
 * </ul>
 *
 * Never a fence after the change, never an effect without a fence before the change. Some rounds
 * force each order with start delays; the rest start together. A second test races the human
 * approval itself against a narrowing.
 */
@Tag("AT-TASK-27")
@Tag("TINV-12")
@Tag("TASK-05")
class AmendmentRaceIT {

  private static final String CUSTOMER = DispatchHarness.CUSTOMER;

  enum Order {
    CHANGE_FIRST,
    COMMIT_THEN_CHANGE,
    FENCE_THEN_CHANGE
  }

  /**
   * Start delays in milliseconds for one round.
   *
   * @param change the task change
   * @param commit the atomic commit
   * @param dispatch the executor worker
   * @param forced the order the delays force, if any
   */
  record Delays(long change, long commit, long dispatch, Order forced) {}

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

  private static void sleep(long millis) throws InterruptedException {
    if (millis > 0) {
      Thread.sleep(millis);
    }
  }

  @Test
  @Tag("AT-TASK-25")
  @Tag("TINV-08")
  void taskChangesRacingCommitAndDispatchFollowTheSerialOrderAtTheTaskRow() throws Exception {
    h = new DispatchHarness("c2_amend_race", true);
    control = new ControlPlane(h);
    List<Delays> schedule = new ArrayList<>();
    for (int i = 0; i < 3; i++) {
      schedule.add(new Delays(0, 500, 500, Order.CHANGE_FIRST));
      schedule.add(new Delays(400, 0, 2_500, Order.COMMIT_THEN_CHANGE));
      schedule.add(new Delays(3_000, 0, 50, Order.FENCE_THEN_CHANGE));
    }
    Random random = new Random(2026092631L);
    for (int i = 0; i < 6; i++) {
      schedule.add(new Delays(random.nextInt(40), random.nextInt(40), random.nextInt(40), null));
    }
    List<String> orders = h.world.orders(schedule.size() * 2, 9_000, CUSTOMER);
    ExecutorService pool = Executors.newFixedThreadPool(3);
    Map<String, Object> evidence = new LinkedHashMap<>();
    Set<Order> forcedSeen = EnumSet.noneOf(Order.class);
    Map<Order, Integer> seen = new LinkedHashMap<>();
    try {
      for (int round = 0; round < schedule.size(); round++) {
        Delays d = schedule.get(round);
        boolean pause = round % 2 == 1;
        String order = orders.get(2 * round);
        String spare = orders.get(2 * round + 1);
        TaskContract task = h.task(List.of(order, spare));
        Pending p = h.pending(task, order, 2_000);
        assertThat(control.approve(p).statusCode()).isEqualTo(200);
        Ready r = h.ready(p);
        RefundDispatcher worker = h.dispatcher();
        CyclicBarrier go = new CyclicBarrier(3);
        Future<HttpResponse<String>> change =
            pool.submit(
                () -> {
                  go.await(30, TimeUnit.SECONDS);
                  sleep(d.change());
                  return pause
                      ? control.pause(task)
                      : control.change(DispatchHarness.next(task, List.of(spare)), "C2 race");
                });
        Future<IntentCommitter.Outcome> commit =
            pool.submit(
                () -> {
                  go.await(30, TimeUnit.SECONDS);
                  sleep(d.commit());
                  return h.commit(r);
                });
        Future<List<String>> dispatch =
            pool.submit(
                () -> {
                  go.await(30, TimeUnit.SECONDS);
                  sleep(d.dispatch());
                  List<String> attempts = new ArrayList<>();
                  long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8);
                  while (System.nanoTime() < deadline) {
                    DispatchResult result = worker.dispatch(r.order());
                    if (result instanceof DispatchResult.Dispatched done) {
                      attempts.add("DISPATCHED " + done.receipt().outcome());
                      break;
                    }
                    DispatchRefusal reason = ((DispatchResult.Refused) result).reason();
                    attempts.add(reason.name());
                    // No outbox entry yet: the commit has not landed (or never will).
                    if (reason != DispatchRefusal.PREREQUISITE_MISSING
                        || (commit.isDone()
                            && !(commit.get() instanceof IntentCommitter.Committed))) {
                      break;
                    }
                    Thread.sleep(10);
                  }
                  return attempts;
                });
        HttpResponse<String> changed = change.get(60, TimeUnit.SECONDS);
        IntentCommitter.Outcome committed = commit.get(60, TimeUnit.SECONDS);
        List<String> attempts = dispatch.get(60, TimeUnit.SECONDS);
        assertThat(changed.statusCode()).as(changed.body()).isEqualTo(200);
        h.recovery().sweep(20);

        List<String> stream = h.evidenceTypesOfTask(task);
        String changeType = pause ? "TASK_PAUSED" : "TASK_VERSION_CHANGED";
        int v = stream.indexOf(changeType);
        int i = stream.indexOf("INTENT_COMMITTED");
        int f = stream.indexOf("DISPATCH_FENCED");
        assertThat(v).as("the change is recorded").isGreaterThanOrEqualTo(0);
        assertThat(Collections.frequency(stream, "INTENT_COMMITTED")).isLessThanOrEqualTo(1);
        assertThat(Collections.frequency(stream, "DISPATCH_FENCED")).isLessThanOrEqualTo(1);
        List<Map<String, Object>> refunds = h.refunds(order);
        Order observed;
        if (i < 0) {
          observed = Order.CHANGE_FIRST;
          assertThat(committed)
              .isEqualTo(new IntentCommitter.Refused(pause ? "TASK_NOT_ACTIVE" : "TASK_STALE"));
          assertThat(f).isNegative();
          assertThat(h.outboxCount(p.actionId())).isZero();
          assertThat(h.grantOf(p.approvalId()).orElseThrow().get("revoked_at")).isNotNull();
        } else {
          assertThat(committed).isEqualTo(new IntentCommitter.Committed(false));
          assertThat(i).as("a commit never lands after the change").isLessThan(v);
          if (f < 0) {
            observed = Order.COMMIT_THEN_CHANGE;
            assertThat(h.actionState(p.actionId())).isEqualTo("CANCELLED");
            assertThat(h.world.reservationState(p.actionId())).isEqualTo("RELEASED");
            assertThat(attempts)
                .last()
                .isIn(
                    pause ? "TASK_NOT_ACTIVE" : "TASK_STALE",
                    DispatchRefusal.ALREADY_DISPATCHED.name());
          } else {
            observed = Order.FENCE_THEN_CHANGE;
            assertThat(f).as("a fence never lands after the change").isGreaterThan(i).isLessThan(v);
            assertThat(attempts).last().isEqualTo("DISPATCHED " + ExecutionOutcome.SUCCEEDED);
            assertThat(h.evidenceField(p.actionId(), "INTENT_COMMITTED", "contract_version"))
                .isEqualTo("1");
          }
        }
        // The provider holds an effect exactly when a fence preceded the change.
        assertThat(refunds).hasSize(observed == Order.FENCE_THEN_CHANGE ? 1 : 0);
        if (!refunds.isEmpty()) {
          assertThat(refunds.get(0)).containsEntry("idempotency_key", p.prepared().downstream());
        }
        assertThat(h.refunds(spare)).isEmpty();
        if (d.forced() != null) {
          assertThat(observed).as("round " + round + " " + d).isEqualTo(d.forced());
          forcedSeen.add(observed);
        }
        seen.merge(observed, 1, Integer::sum);
        h.assertChainValid(task);
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("change", pause ? "pause" : "narrowing");
        entry.put("delays_ms", List.of(d.change(), d.commit(), d.dispatch()));
        entry.put("forced", String.valueOf(d.forced()));
        entry.put("observed", observed.name());
        entry.put("commit", String.valueOf(committed));
        entry.put("dispatch_attempts", attempts);
        entry.put("task_stream", stream);
        entry.put("provider_refunds", refunds.size());
        evidence.put("round-" + round, entry);
      }
    } finally {
      pool.shutdownNow();
    }
    assertThat(forcedSeen).containsExactlyInAnyOrder(Order.values());
    evidence.put("observed_orders", seen);
    h.world.evidence("amendment-race", evidence);
  }

  /**
   * A human approval racing a narrowing that removes the order: whichever lands first, no usable
   * grant remains (none issued, or issued and revoked in the narrowing's transaction), the request
   * ends INVALIDATED, the action DENIED, and the grant cannot be claimed.
   */
  @Test
  @Tag("AT-TASK-25")
  @Tag("AT-APPR-03")
  void anApprovalRacingANarrowingNeverLeavesAUsableGrant() throws Exception {
    h = new DispatchHarness("c2_approve_race", true);
    control = new ControlPlane(h);
    int rounds = 8;
    List<String> orders = h.world.orders(rounds * 2, 9_000, CUSTOMER);
    ExecutorService pool = Executors.newFixedThreadPool(2);
    Map<String, Object> evidence = new LinkedHashMap<>();
    Map<String, Integer> winners = new LinkedHashMap<>();
    try {
      for (int round = 0; round < rounds; round++) {
        String order = orders.get(2 * round);
        String spare = orders.get(2 * round + 1);
        TaskContract task = h.task(List.of(order, spare));
        Pending p = h.pending(task, order, 2_000);
        long approveDelay = round < 2 ? 400 : 0;
        long changeDelay = round >= 2 && round < 4 ? 600 : 0;
        CyclicBarrier go = new CyclicBarrier(2);
        Future<HttpResponse<String>> approve =
            pool.submit(
                () -> {
                  go.await(30, TimeUnit.SECONDS);
                  sleep(approveDelay);
                  return control.approve(p);
                });
        Future<HttpResponse<String>> change =
            pool.submit(
                () -> {
                  go.await(30, TimeUnit.SECONDS);
                  sleep(changeDelay);
                  return control.change(DispatchHarness.next(task, List.of(spare)), "C2 race");
                });
        HttpResponse<String> approved = approve.get(60, TimeUnit.SECONDS);
        HttpResponse<String> changed = change.get(60, TimeUnit.SECONDS);
        assertThat(changed.statusCode()).as(changed.body()).isEqualTo(200);
        var grant = h.grantOf(p.approvalId());
        String winner = approved.statusCode() == 200 ? "APPROVAL_FIRST" : "NARROWING_FIRST";
        if (approved.statusCode() == 200) {
          assertThat(grant).isPresent();
          assertThat(grant.get().get("revoked_at")).as("revoked by the narrowing").isNotNull();
          assertThat(
                  h.claim(
                      (String) grant.get().get("grant_id"),
                      (String) grant.get().get("payload_digest"),
                      "att-late-" + p.actionId()))
              .isIn("GRANT_REVOKED", "TASK_STALE");
        } else {
          assertThat(grant).isEmpty();
        }
        if (round < 2) {
          assertThat(winner).isEqualTo("NARROWING_FIRST");
        } else if (round < 4) {
          assertThat(winner).isEqualTo("APPROVAL_FIRST");
        }
        assertThat(h.approvalStatus(p.approvalId())).isEqualTo("INVALIDATED");
        assertThat(h.actionState(p.actionId())).isEqualTo("DENIED");
        assertThat(h.refunds(order)).isEmpty();
        winners.merge(winner, 1, Integer::sum);
        evidence.put(
            "round-" + round,
            Map.of(
                "winner",
                winner,
                "approval_http",
                approved.statusCode(),
                "grant",
                grant.map(g -> "revoked=" + (g.get("revoked_at") != null)).orElse("none"),
                "task_stream",
                h.evidenceTypesOfTask(task)));
        h.assertChainValid(task);
      }
    } finally {
      pool.shutdownNow();
    }
    assertThat(winners).containsKeys("APPROVAL_FIRST", "NARROWING_FIRST");
    evidence.put("winners", winners);
    h.world.evidence("approval-vs-narrowing", evidence);
  }
}
