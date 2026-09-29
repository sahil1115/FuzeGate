package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.e2e.DispatchHarness.Committed;
import dev.fuzegate.e2e.DispatchHarness.Pending;
import dev.fuzegate.e2e.DispatchHarness.Ready;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C2: approvals consumed under real concurrency. Humans approve over HTTP through the
 * real control service and the local development IdP; broker replicas race the atomic
 * dispatch-ready commit (or the claim-first grant claim) for one approval; executor replicas and a
 * recovery sweeper race one outbox. Real PostgreSQL, real Cedar processes, the synthetic provider.
 * Effects are counted from the provider's own records, and every task's evidence chain must verify
 * after the races (concurrent appends from several services).
 */
@Tag("AT-APPR-03")
@Tag("ADV-07")
@Tag("INV-06")
class ApprovalRaceIT {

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

  /** Another broker replica's attempt 1 of the same approved action (its own intent id). */
  private static Ready rival(Ready r) {
    ExecutionIntent i = r.order().intent();
    ExecutionIntent other =
        DispatchHarness.intent("att-1r-" + r.prepared().actionId(), i.envelope(), 1);
    return new Ready(
        r.prepared(),
        new DispatchOrder(other, r.order().action()),
        r.decision(),
        r.grant(),
        r.grantPayload());
  }

  private static long count(List<String> types, String type) {
    return Collections.frequency(types, type);
  }

  /**
   * Two broker replicas race one human approval. Even rounds: both run the atomic commit with their
   * own attempt ids. Odd rounds: one runs the claim-first grant claim while the other commits. The
   * grant row lock serializes them: exactly one wins, the other is GRANT_CONSUMED. Two executor
   * replicas then race the outbox: the provider refunds the winner once, with the committed key,
   * and nothing when the claim-first attempt won without an intent.
   */
  @Test
  @Tag("ADV-06")
  @Tag("AT-EVID-02")
  @Tag("AT-APPR-04")
  void twoBrokerReplicasRacingOneApprovalConsumeItOnce() throws Exception {
    h = new DispatchHarness("c2_race_grant", true);
    control = new ControlPlane(h);
    int rounds = 8;
    List<String> orders = h.world.orders(rounds, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);
    ExecutorService pool = Executors.newFixedThreadPool(4);
    Map<String, Object> evidence = new LinkedHashMap<>();
    try {
      for (int i = 0; i < rounds; i++) {
        String order = orders.get(i);
        Pending p = h.pending(task, order, 2_000);
        assertThat(control.approve(p).statusCode()).as("approval over HTTP").isEqualTo(200);
        Ready r = h.ready(p);
        String action = r.prepared().actionId();
        String grant = r.grant().orElseThrow().value();
        CyclicBarrier go = new CyclicBarrier(2);
        boolean claimFirst = i % 2 == 1;
        Ready other = rival(r);
        String otherAttempt = claimFirst ? "att-1c-" + action : other.order().intent().id().value();
        Future<String> a =
            pool.submit(
                () -> {
                  go.await(30, TimeUnit.SECONDS);
                  return String.valueOf(h.commit(r));
                });
        Future<String> b =
            pool.submit(
                () -> {
                  go.await(30, TimeUnit.SECONDS);
                  return claimFirst ? h.claim(r, otherAttempt) : String.valueOf(h.commit(other));
                });
        String first = a.get(60, TimeUnit.SECONDS);
        String second = b.get(60, TimeUnit.SECONDS);
        boolean commitWon = first.equals(String.valueOf(new IntentCommitter.Committed(false)));
        boolean otherWon =
            claimFirst
                ? second.equals("CLAIMED")
                : second.equals(String.valueOf(new IntentCommitter.Committed(false)));
        assertThat(commitWon ^ otherWon).as(first + " / " + second).isTrue();
        String loser = commitWon ? second : first;
        assertThat(loser)
            .isIn("GRANT_CONSUMED", String.valueOf(new IntentCommitter.Refused("GRANT_CONSUMED")));
        String winnerAttempt = commitWon ? r.order().intent().id().value() : otherAttempt;
        Map<String, Object> grantRow = h.grantOf(p.approvalId()).orElseThrow();
        assertThat(grantRow).containsEntry("consumed_by_attempt_id", winnerAttempt);
        assertThat(
                h.world.single(
                    "select count(*) from fuzegate.execution_attempts where action_id = ?", action))
            .isEqualTo(1);
        long intents =
            h.world.single(
                "select count(*) from fuzegate.execution_intents where action_id = ?", action);
        assertThat(intents).isEqualTo(claimFirst && !commitWon ? 0 : 1);

        // Two executor replicas race the outbox; the losing attempt's order is also presented.
        RefundDispatcher w1 = h.dispatcher();
        RefundDispatcher w2 = h.dispatcher();
        Ready loserReady = commitWon ? other : r;
        CyclicBarrier drain = new CyclicBarrier(3);
        Future<List<DispatchResult>> d1 =
            pool.submit(
                () -> {
                  drain.await(30, TimeUnit.SECONDS);
                  return w1.dispatchDue(5);
                });
        Future<List<DispatchResult>> d2 =
            pool.submit(
                () -> {
                  drain.await(30, TimeUnit.SECONDS);
                  return w2.dispatchDue(5);
                });
        Future<DispatchResult> named =
            pool.submit(
                () -> {
                  drain.await(30, TimeUnit.SECONDS);
                  return h.dispatcher().dispatch(loserReady.order());
                });
        List<DispatchResult> results = new ArrayList<>(d1.get(60, TimeUnit.SECONDS));
        results.addAll(d2.get(60, TimeUnit.SECONDS));
        DispatchResult namedResult = named.get(60, TimeUnit.SECONDS);
        assertThat(namedResult).isInstanceOf(DispatchResult.Refused.class);
        List<DispatchResult> dispatched =
            results.stream().filter(DispatchResult.Dispatched.class::isInstance).toList();
        List<Map<String, Object>> refunds = h.refunds(order);
        List<String> types = h.evidenceTypes(action);
        if (intents == 1) {
          assertThat(dispatched).hasSize(1);
          assertThat(((DispatchResult.Dispatched) dispatched.get(0)).receipt().outcome())
              .isEqualTo(ExecutionOutcome.SUCCEEDED);
          assertThat(refunds).hasSize(1);
          assertThat(refunds.get(0))
              .containsEntry("idempotency_key", r.prepared().downstream())
              .containsEntry("amount_minor", 2_000);
          assertThat(count(types, "DISPATCH_FENCED")).isEqualTo(1);
          assertThat(count(types, "INTENT_COMMITTED")).isEqualTo(1);
          assertThat(h.evidenceField(action, "INTENT_COMMITTED", "intent_id"))
              .isEqualTo(winnerAttempt);
        } else {
          // The claim-first attempt won and never committed an intent: nothing can be sent.
          assertThat(dispatched).isEmpty();
          assertThat(refunds).isEmpty();
          assertThat(types).doesNotContain("INTENT_COMMITTED", "DISPATCH_FENCED");
          assertThat(h.actionState(action)).isEqualTo("RESERVED");
        }
        assertThat(count(types, "GRANT_CLAIMED")).isEqualTo(1);
        Map<String, Object> round = new LinkedHashMap<>();
        round.put("protocol", claimFirst ? "claim-first vs commit" : "commit vs commit");
        round.put("action_id", action);
        round.put("grant_id", grant);
        round.put("outcomes", List.of(first, second));
        round.put("winner_attempt", winnerAttempt);
        round.put("named_loser_dispatch", String.valueOf(namedResult));
        round.put("provider_refunds", refunds.size());
        round.put("provider_keys", refunds.stream().map(x -> x.get("idempotency_key")).toList());
        round.put("snapshot", h.snapshot(r));
        evidence.put("round-" + i, round);
      }
      h.assertChainValid(task);
      h.world.evidence("grant-race", evidence);
    } finally {
      pool.shutdownNow();
    }
  }

  /**
   * Two executor replicas, a replica of another executor, a named-dispatch path and a recovery
   * sweeper race one outbox of ten human-approved intents. Every intent is dispatched exactly once
   * by exactly one worker; the other executor gets nothing; recovery never cancels or marks UNKNOWN
   * a live dispatch; the provider holds one refund per order, each with its committed key.
   */
  @Test
  @Tag("INV-08")
  @Tag("AT-EVID-02")
  @Tag("ADV-06")
  void executorReplicasRacingOneOutboxDispatchEachApprovedIntentOnce() throws Exception {
    h = new DispatchHarness("c2_race_outbox", true);
    control = new ControlPlane(h);
    int n = 10;
    List<String> orders = h.world.orders(n, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);
    List<Committed> committed = new ArrayList<>();
    for (String order : orders) {
      Pending p = h.pending(task, order, 1_500);
      assertThat(control.approve(p).statusCode()).isEqualTo(200);
      Ready r = h.ready(p);
      assertThat(h.commit(r)).isEqualTo(new IntentCommitter.Committed(false));
      committed.add(new Committed(r));
    }
    RefundDispatcher a = h.dispatcher();
    RefundDispatcher b = h.dispatcher();
    RefundDispatcher named = h.dispatcher();
    RefundDispatcher otherExecutor =
        h.dispatcher(
            new ExecutorId("executor-other-02"),
            h.world.p.provider.baseUrl(),
            h.credentials(h.credentialFile),
            null,
            Clock.systemUTC());
    DispatchRecovery recovery = h.recovery();
    List<Committed> shuffled = new ArrayList<>(committed);
    Collections.shuffle(shuffled, new Random(2026092621L));
    Map<String, List<String>> byWorker = new ConcurrentHashMap<>();
    List<DispatchResult> all = new CopyOnWriteArrayList<>();
    List<DispatchResult> otherResults = new CopyOnWriteArrayList<>();
    List<String> sweeps = new CopyOnWriteArrayList<>();
    AtomicBoolean done = new AtomicBoolean();
    ExecutorService pool = Executors.newFixedThreadPool(5);
    CyclicBarrier go = new CyclicBarrier(5);
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(120);
    try {
      List<Future<?>> futures = new ArrayList<>();
      for (Map.Entry<String, RefundDispatcher> w :
          Map.of("replica-a", a, "replica-b", b).entrySet()) {
        futures.add(
            pool.submit(
                () -> {
                  go.await(30, TimeUnit.SECONDS);
                  while (!done.get() && System.nanoTime() < deadline) {
                    for (DispatchResult result : w.getValue().dispatchDue(3)) {
                      all.add(result);
                      if (result instanceof DispatchResult.Dispatched d) {
                        byWorker
                            .computeIfAbsent(w.getKey(), k -> new CopyOnWriteArrayList<>())
                            .add(d.receipt().actionId().value());
                      }
                    }
                    if (h.world.single(
                            "select count(*) from fuzegate.dispatch_outbox"
                                + " where executor_id = ? and status in ('PENDING', 'CLAIMED')",
                            DispatchHarness.EXECUTOR.value())
                        == 0) {
                      done.set(true);
                    }
                  }
                  return null;
                }));
      }
      futures.add(
          pool.submit(
              () -> {
                go.await(30, TimeUnit.SECONDS);
                for (Committed c : shuffled) {
                  DispatchResult result = named.dispatch(c.order());
                  all.add(result);
                  if (result instanceof DispatchResult.Dispatched d) {
                    byWorker
                        .computeIfAbsent("named", k -> new CopyOnWriteArrayList<>())
                        .add(d.receipt().actionId().value());
                  }
                }
                return null;
              }));
      futures.add(
          pool.submit(
              () -> {
                go.await(30, TimeUnit.SECONDS);
                while (!done.get() && System.nanoTime() < deadline) {
                  otherResults.addAll(otherExecutor.dispatchDue(10));
                }
                return null;
              }));
      futures.add(
          pool.submit(
              () -> {
                go.await(30, TimeUnit.SECONDS);
                while (!done.get() && System.nanoTime() < deadline) {
                  recovery.sweep(20).values().forEach(o -> sweeps.add(o.name()));
                }
                return null;
              }));
      for (Future<?> f : futures) {
        f.get(150, TimeUnit.SECONDS);
      }
    } finally {
      pool.shutdownNow();
    }

    assertThat(done.get()).as("the outbox drained").isTrue();
    List<DispatchResult> dispatched =
        all.stream().filter(DispatchResult.Dispatched.class::isInstance).toList();
    assertThat(dispatched).hasSize(n);
    assertThat(
            dispatched.stream()
                .map(d -> ((DispatchResult.Dispatched) d).receipt().actionId().value())
                .distinct())
        .hasSize(n);
    assertThat(
            all.stream()
                .filter(DispatchResult.Refused.class::isInstance)
                .map(r -> ((DispatchResult.Refused) r).reason())
                .distinct())
        .allMatch(
            reason ->
                reason == DispatchRefusal.CLAIM_HELD
                    || reason == DispatchRefusal.ALREADY_DISPATCHED);
    // The other executor never claims an entry addressed to this one.
    assertThat(otherResults).isEmpty();
    // Recovery racing live workers never cancels or marks UNKNOWN a live dispatch.
    assertThat(sweeps).doesNotContain("ABANDONED", "MARKED_UNKNOWN", "REQUEUED");
    for (Committed c : committed) {
      List<Map<String, Object>> refunds = h.refunds(c.orderId());
      assertThat(refunds).as(c.orderId()).hasSize(1);
      assertThat(refunds.get(0)).containsEntry("idempotency_key", c.prepared().downstream());
      assertThat(h.actionState(c.actionId())).isEqualTo("SUCCEEDED");
      assertThat(count(h.evidenceTypes(c.actionId()), "DISPATCH_FENCED")).isEqualTo(1);
      assertThat(h.outbox(c.order().intent().id().value())).containsEntry("status", "DONE");
    }
    assertThat(h.world.single("select count(*) from fuzegate.executor_dispatches")).isEqualTo(n);
    h.assertChainValid(task);
    h.assertNoSensitiveEvidence(task, List.of(CUSTOMER));
    Map<String, Object> evidence = new LinkedHashMap<>();
    evidence.put("dispatched_by_worker", byWorker);
    evidence.put(
        "refusals",
        all.stream()
            .filter(DispatchResult.Refused.class::isInstance)
            .map(r -> ((DispatchResult.Refused) r).reason().name())
            .toList());
    evidence.put("other_executor_results", otherResults.size());
    evidence.put("recovery_sweep_outcomes", sweeps.stream().distinct().toList());
    evidence.put(
        "provider_refunds_per_order",
        committed.stream().map(c -> h.refunds(c.orderId()).size()).toList());
    h.world.evidence("outbox-race", evidence);
  }
}
