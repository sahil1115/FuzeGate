package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.broker.policy.PolicyRuntime;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;
import dev.fuzegate.domain.task.TaskReferenceResolver.TaskSnapshot;
import dev.fuzegate.e2e.RefundWorker.Attempt;
import dev.fuzegate.e2e.RefundWorker.Stage;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.decision.PolicyDecision;
import dev.fuzegate.policy.decision.PolicyReason;
import dev.fuzegate.policy.decision.PolicyRequest;
import dev.fuzegate.policy.decision.Target;
import dev.fuzegate.policy.decision.TaskState;
import dev.fuzegate.testing.DbRole;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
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
 * Checkpoint B2: two competing workers (each with its own connection pool, idempotency store,
 * budget ledger, transport and real out-of-process Cedar evaluator) against real PostgreSQL and the
 * synthetic provider. Every race is released by a barrier; assertions are about committed ledger
 * totals and the provider's own refund records, never about timing. Which operation won each race
 * is written to {@code target/b2-evidence}.
 */
@Tag("AT-BUD-02")
@Tag("ADV-07")
@Tag("INV-07")
@Tag("INV-08")
@Tag("TINV-08")
class ConcurrentRefundsIT {

  private final List<PolicyRuntime> runtimes = new ArrayList<>();
  private final List<FaultingDataSource> ledgers = new ArrayList<>();

  @AfterEach
  void closeRuntimes() {
    runtimes.forEach(PolicyRuntime::close);
  }

  private RefundWorker worker(String name, B2World world, Path bundles) throws Exception {
    PolicyRuntime runtime = world.policyRuntime(bundles);
    runtimes.add(runtime);
    assertThat(runtime.ready()).as("policy active for " + name).isTrue();
    warm(runtime);
    // No faults scheduled: the wrapper only records every database error the ledger sees.
    FaultingDataSource ledger = new FaultingDataSource(name, world.dataSource(DbRole.BROKER));
    ledgers.add(ledger);
    return new RefundWorker(
        name,
        world,
        world.dataSource(DbRole.BROKER),
        ledger,
        runtime.decisions(),
        world.p.provider.baseUrl(),
        dev.fuzegate.adapters.transport.HostResolver.SYSTEM);
  }

  /**
   * Starts every evaluator process of a replica before a race. A cold pool under simultaneous first
   * use can leave a caller past its acquire timeout, which denies (fail closed, reported in
   * checkpoint-B2 §7); a race must measure the ledger, not evaluator start-up.
   */
  private static void warm(PolicyRuntime runtime) throws Exception {
    PolicyRequest request = request(coversCustomerB(), "order-B-1", "cust-B");
    for (int round = 0; round < 10; round++) {
      List<Callable<Boolean>> calls = new ArrayList<>();
      for (int i = 0; i < 4; i++) {
        calls.add(() -> !runtime.decisions().decide(request).denied());
      }
      ExecutorService pool = Executors.newFixedThreadPool(calls.size());
      try {
        boolean allAnswered = true;
        for (Future<Boolean> f : pool.invokeAll(calls)) {
          allAnswered &= f.get(60, TimeUnit.SECONDS);
        }
        if (allAnswered) {
          return;
        }
      } finally {
        pool.shutdownNow();
      }
    }
    throw new AssertionError("the evaluator pool never answered four concurrent decisions");
  }

  private List<String> ledgerErrors() {
    List<String> all = new ArrayList<>();
    ledgers.forEach(l -> all.addAll(l.events()));
    return all;
  }

  /** Releases all tasks at once through a barrier and returns their results in task order. */
  private static List<Attempt> race(List<Callable<Attempt>> tasks) throws Exception {
    CyclicBarrier start = new CyclicBarrier(tasks.size());
    ExecutorService pool = Executors.newFixedThreadPool(tasks.size());
    try {
      List<Future<Attempt>> futures = new ArrayList<>();
      for (Callable<Attempt> task : tasks) {
        futures.add(
            pool.submit(
                () -> {
                  start.await(30, TimeUnit.SECONDS);
                  return task.call();
                }));
      }
      List<Attempt> out = new ArrayList<>();
      for (Future<Attempt> f : futures) {
        out.add(f.get(120, TimeUnit.SECONDS));
      }
      return out;
    } finally {
      pool.shutdownNow();
    }
  }

  private static long count(List<Attempt> attempts, Stage stage) {
    return attempts.stream().filter(a -> a.stage() == stage).count();
  }

  private Map<String, Object> evidence(
      String schedule, List<Attempt> attempts, List<Map<String, Object>> provider) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("schedule", schedule);
    m.put("ledger_database_errors", ledgerErrors());
    List<Attempt> byFinish = new ArrayList<>(attempts);
    byFinish.sort(java.util.Comparator.comparingLong(Attempt::finishedNanos));
    m.put("attempts_in_finish_order", byFinish.stream().map(Attempt::evidence).toList());
    m.put(
        "winners",
        attempts.stream()
            .filter(a -> a.stage() == Stage.SUCCEEDED)
            .map(a -> a.worker() + " " + a.order() + " " + a.actionId().orElse(""))
            .toList());
    m.put("provider_refunds", provider);
    return m;
  }

  /** Provider refunds, keyed by downstream key, must be exactly the SUCCEEDED attempts. */
  private static void providerMatches(List<Attempt> attempts, List<Map<String, Object>> provider) {
    assertThat(provider.stream().map(r -> (String) r.get("idempotency_key")).toList())
        .containsExactlyInAnyOrderElementsOf(
            attempts.stream()
                .filter(a -> a.stage() == Stage.SUCCEEDED)
                .map(a -> a.downstreamKey().orElseThrow())
                .toList());
  }

  // ----------------------------------------------------------------------------- races

  @Test
  @Tag("TASK-10")
  @Tag("AT-BUD-04")
  void twoWorkersRacingForTheLastTaskCapacityNeverExceedIt() throws Exception {
    B2World world = new B2World("last_capacity", B2World.onlyBinding(Map.of()));
    Path bundles = world.baselineBundles();
    RefundWorker w1 = worker("worker-1", world, bundles);
    RefundWorker w2 = worker("worker-2", world, bundles);
    List<String> orders = world.orders(8, 5_000);
    // 120.00 of task capacity; eight 40.00 refunds race for it: exactly three fit.
    TaskContract task = world.task(orders, B2World.ceilings(12_000, 5_000, 10, 10));
    List<Callable<Attempt>> tasks = new ArrayList<>();
    for (int i = 0; i < orders.size(); i++) {
      RefundWorker w = i % 2 == 0 ? w1 : w2;
      String order = orders.get(i);
      String run = "run-lc-" + i;
      tasks.add(() -> w.attempt(task, run, order, 4_000, "idem-" + UUID.randomUUID()));
    }
    List<Attempt> attempts = race(tasks);
    List<Map<String, Object>> provider = world.providerRefunds(orders);
    world.evidence(
        "last-capacity", evidence("8 attempts, 1 barrier, 2 workers", attempts, provider));

    assertThat(count(attempts, Stage.SUCCEEDED)).isEqualTo(3);
    assertThat(count(attempts, Stage.BUDGET_DENIED)).isEqualTo(5);
    assertThat(attempts)
        .filteredOn(a -> a.stage() == Stage.BUDGET_DENIED)
        .allSatisfy(a -> assertThat(a.detail()).isEqualTo("TASK_LIMIT_EXCEEDED"));
    providerMatches(attempts, provider);
    assertThat(world.providerRefundTotal(orders)).isEqualTo(12_000);
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "consumed_amount")).isEqualTo(12_000);
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "reserved_amount")).isZero();
    assertThat(world.accountsOverLimit()).isZero();
    // Both workers took part.
    assertThat(attempts.stream().map(Attempt::worker).distinct()).hasSize(2);
  }

  @Test
  @Tag("AT-RECON-01")
  @Tag("AT-RECON-03")
  void identicalRequestsRepeatedConcurrentlyMakeExactlyOneRefund() throws Exception {
    B2World world = new B2World("identical", B2World.onlyBinding(Map.of()));
    Path bundles = world.baselineBundles();
    RefundWorker w1 = worker("worker-1", world, bundles);
    RefundWorker w2 = worker("worker-2", world, bundles);
    List<String> orders = world.orders(1, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    String key = "idem-" + UUID.randomUUID();
    List<Callable<Attempt>> tasks = new ArrayList<>();
    for (int i = 0; i < 6; i++) {
      RefundWorker w = i % 2 == 0 ? w1 : w2;
      String run = "run-id-" + i;
      tasks.add(() -> w.attempt(task, run, orders.get(0), 1_000, key));
    }
    List<Attempt> attempts = race(tasks);
    List<Map<String, Object>> provider = world.providerRefunds(orders);
    world.evidence(
        "identical", evidence("6 identical requests, 1 key, 2 workers", attempts, provider));

    assertThat(count(attempts, Stage.SUCCEEDED)).isEqualTo(1);
    assertThat(count(attempts, Stage.IDEMPOTENT_REPLAY)).isEqualTo(5);
    assertThat(attempts.stream().map(a -> a.actionId().orElseThrow()).distinct()).hasSize(1);
    assertThat(attempts.stream().map(a -> a.downstreamKey().orElseThrow()).distinct()).hasSize(1);
    providerMatches(attempts, provider);
    assertThat(provider).hasSize(1);
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "consumed_amount")).isEqualTo(1_000);
  }

  @Test
  @Tag("AT-RECON-01")
  void theSameKeyWithDifferentAmountsCreatesOneActionAndConflictsTheOther() throws Exception {
    B2World world = new B2World("conflict", B2World.onlyBinding(Map.of()));
    Path bundles = world.baselineBundles();
    RefundWorker w1 = worker("worker-1", world, bundles);
    RefundWorker w2 = worker("worker-2", world, bundles);
    List<String> orders = world.orders(1, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    String key = "idem-" + UUID.randomUUID();
    List<Callable<Attempt>> tasks = new ArrayList<>();
    for (int i = 0; i < 4; i++) {
      RefundWorker w = i % 2 == 0 ? w1 : w2;
      long amount = i % 2 == 0 ? 1_000 : 1_500;
      String run = "run-cf-" + i;
      tasks.add(() -> w.attempt(task, run, orders.get(0), amount, key));
    }
    List<Attempt> attempts = race(tasks);
    List<Map<String, Object>> provider = world.providerRefunds(orders);
    world.evidence(
        "conflict", evidence("1 key, amounts 10.00 and 15.00, 2 workers", attempts, provider));

    Attempt winner =
        attempts.stream().filter(a -> a.stage() == Stage.SUCCEEDED).findFirst().orElseThrow();
    assertThat(count(attempts, Stage.SUCCEEDED)).isEqualTo(1);
    for (Attempt a : attempts) {
      if (a.equals(winner)) {
        continue;
      }
      assertThat(a.stage())
          .as(a.toString())
          .isEqualTo(
              a.minor() == winner.minor() ? Stage.IDEMPOTENT_REPLAY : Stage.IDEMPOTENCY_CONFLICT);
    }
    assertThat(provider).hasSize(1);
    assertThat(((Number) provider.get(0).get("amount_minor")).longValue())
        .isEqualTo(winner.minor());
  }

  @Test
  @Tag("AT-TASK-16")
  @Tag("TASK-07")
  @Tag("TINV-12")
  void newRunsAndANewContractVersionNeverResetTheSharedTaskCeiling() throws Exception {
    B2World world = new B2World("persistence", B2World.onlyBinding(Map.of()));
    Path bundles = world.baselineBundles();
    RefundWorker w1 = worker("worker-1", world, bundles);
    RefundWorker w2 = worker("worker-2", world, bundles);
    List<String> orders = world.orders(5, 5_000);
    TaskContract v1 = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    // Two runs under version 1.
    List<Attempt> first =
        race(
            List.of(
                () -> w1.attempt(v1, "run-p-1", orders.get(0), 3_000, "idem-" + UUID.randomUUID()),
                () ->
                    w2.attempt(v1, "run-p-2", orders.get(1), 3_000, "idem-" + UUID.randomUUID())));
    assertThat(count(first, Stage.SUCCEEDED)).isEqualTo(2);
    // A trusted amendment: version 2, generation 3, same ceilings. New runs race for the rest.
    TaskContract v2 = world.amend(v1, 3);
    List<Attempt> second =
        race(
            List.of(
                () ->
                    w1.attempt(
                        v2, v2, "run-p-3", orders.get(2), 3_000, "idem-" + UUID.randomUUID(), 3),
                () ->
                    w2.attempt(
                        v2, v2, "run-p-4", orders.get(3), 3_000, "idem-" + UUID.randomUUID(), 3)));
    assertThat(count(second, Stage.SUCCEEDED)).isEqualTo(1);
    assertThat(second)
        .filteredOn(a -> a.stage() == Stage.BUDGET_DENIED)
        .singleElement()
        .extracting(Attempt::detail)
        .isEqualTo("TASK_LIMIT_EXCEEDED");
    // A request still bound to version 1 is stale and denied before any reservation.
    Attempt stale =
        w1.attempt(v1, v2, "run-p-5", orders.get(4), 500, "idem-" + UUID.randomUUID(), 2);
    assertThat(stale.stage()).isEqualTo(Stage.POLICY_DENIED);
    assertThat(stale.detail()).isEqualTo(PolicyReason.TASK_VERSION_STALE.name());

    List<Attempt> all = new ArrayList<>(first);
    all.addAll(second);
    all.add(stale);
    List<Map<String, Object>> provider = world.providerRefunds(orders);
    world.evidence(
        "persistence", evidence("2 runs v1, amend to v2, 2 new runs race", all, provider));
    providerMatches(all, provider);
    assertThat(world.providerRefundTotal(orders)).isEqualTo(9_000);
    assertThat(world.accountSum(v1, "MONEY_MINOR_UNITS", "consumed_amount")).isEqualTo(9_000);
    assertThat(world.accountsOverLimit()).isZero();
  }

  @Test
  @Tag("TASK-03")
  @Tag("AT-TASK-02")
  @Tag("TINV-02")
  @Tag("TINV-03")
  void aGloballyPermittedRefundForCustomerBIsDeniedUnderCustomerAsTaskWithNoProviderEffect()
      throws Exception {
    B2World world = new B2World("task03", B2World.onlyBinding(Map.of()));
    Path bundles = world.baselineBundles();
    RefundWorker w1 = worker("worker-1", world, bundles);
    List<String> orders = world.orders(1, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    long refundsForB = world.providerRefunds(List.of("order-B-1")).size();
    long accessesForB = world.providerLog("order-B-1").size();

    // Company policy alone permits the refund: under a task that does cover customer B, the same
    // request is not denied.
    TaskContract coversB = coversCustomerB();
    PolicyDecision permitted = w1.decisions.decide(request(coversB, "order-B-1", "cust-B"));
    assertThat(permitted.denied()).isFalse();
    // Under customer A's task: denied by the task, whatever the company policy says.
    PolicyDecision denied =
        w1.decisions.decide(request(task, "order-B-1", "cust-B", w1.snapshot(task)));
    assertThat(denied.reason()).isEqualTo(PolicyReason.TASK_SCOPE_VIOLATION);
    // Through the whole flow: trusted resolution refuses it before any provider access.
    Attempt attempt = w1.attempt(task, "run-b-1", "order-B-1", 1_000, "idem-" + UUID.randomUUID());
    assertThat(attempt.stage()).isEqualTo(Stage.RESOLUTION_DENIED);

    // The provider's own records: no refund of order-B-1 and no request about it at all.
    assertThat(world.providerRefunds(List.of("order-B-1"))).hasSize((int) refundsForB);
    assertThat(world.providerLog("order-B-1")).hasSize((int) accessesForB);
    assertThat(refundsForB).isZero();
    world.evidence(
        "task03",
        Map.of(
            "company_only_decision", permitted.outcome().name(),
            "task_a_decision", denied.reason().name(),
            "flow", attempt.evidence(),
            "provider_refunds_order_B_1", world.providerRefunds(List.of("order-B-1")).size()));
  }

  private static TaskContract coversCustomerB() {
    TaskContract c =
        B2World.contract(
            new TaskId("task-b2-cust-b"), 1, List.of(), B2World.ceilings(10_000, 5_000, 10, 10));
    return new TaskContract(
        c.taskId(),
        c.contractVersion(),
        c.tenant(),
        c.initiatingPrincipal(),
        c.workloads(),
        c.lineage(),
        c.environment(),
        c.objective(),
        c.allowedOperations(),
        c.prohibitedOperations(),
        List.of(
            ResourceScope.exact(ResourceKind.CUSTOMER, "cust-B"),
            ResourceScope.exact(ResourceKind.ORDER, "order-B-1"),
            ResourceScope.exact(ResourceKind.ORDER, "order-A-1")),
        c.destinations(),
        c.ceilings(),
        c.approvalObligations(),
        c.validity(),
        c.completionConditions(),
        c.provenance());
  }

  private static PolicyRequest request(TaskContract task, String order, String owner) {
    return request(
        task,
        order,
        owner,
        new TaskSnapshot(
            task.taskId(),
            task.tenant(),
            TaskLifecycleState.ACTIVE,
            2,
            task.contractVersion(),
            task.contractDigest(),
            task.environment(),
            task.validity().notBefore(),
            task.validity().expiresAt()));
  }

  private static PolicyRequest request(
      TaskContract task, String order, String owner, TaskSnapshot snapshot) {
    return new PolicyRequest(
        new RunContext(
            SampleContracts.TENANT,
            SampleContracts.WORKLOAD,
            new RunId("run-b-policy"),
            SampleContracts.INITIATOR,
            Environment.SANDBOX),
        CapabilityRegistry.PAYMENTS_ADAPTER,
        Operation.REFUND_CREATE,
        new Target(
            ResourceKind.ORDER,
            new ResourceId(order),
            Optional.of(new ResourceId(owner)),
            Optional.of(new Money(1_000, "USD"))),
        new TaskState.Bound(
            new TaskBindingRef(task.taskId(), task.contractVersion(), task.contractDigest()),
            2,
            snapshot,
            task),
        RefundWorker.FULL_AUTHORITY,
        List.of(),
        Instant.now());
  }

  @Test
  @Tag("AT-BUD-01")
  @Tag("AT-TASK-17")
  void additiveTenantLimitsHoldAcrossTasksAndWorkers() throws Exception {
    B2World world =
        new B2World("tenant_cap", B2World.onlyBinding(Map.of("TENANT/MONEY_MINOR_UNITS", 10_000L)));
    Path bundles = world.baselineBundles();
    RefundWorker w1 = worker("worker-1", world, bundles);
    RefundWorker w2 = worker("worker-2", world, bundles);
    List<String> ordersA = world.orders(3, 5_000);
    List<String> ordersB = world.orders(3, 5_000);
    TaskContract taskA = world.task(ordersA, B2World.ceilings(15_000, 5_000, 10, 10));
    TaskContract taskB = world.task(ordersB, B2World.ceilings(15_000, 5_000, 10, 10));
    List<Callable<Attempt>> tasks = new ArrayList<>();
    for (int i = 0; i < 3; i++) {
      String a = ordersA.get(i);
      String b = ordersB.get(i);
      String runA = "run-ta-" + i;
      String runB = "run-tb-" + i;
      tasks.add(() -> w1.attempt(taskA, runA, a, 3_000, "idem-" + UUID.randomUUID()));
      tasks.add(() -> w2.attempt(taskB, runB, b, 3_000, "idem-" + UUID.randomUUID()));
    }
    List<Attempt> attempts = race(tasks);
    List<String> all = new ArrayList<>(ordersA);
    all.addAll(ordersB);
    List<Map<String, Object>> provider = world.providerRefunds(all);
    world.evidence(
        "tenant-cap", evidence("6 attempts on 2 tasks, tenant cap 100.00", attempts, provider));

    // The tenant cap (100.00) binds across both tasks: three 30.00 refunds fit, not four.
    assertThat(count(attempts, Stage.SUCCEEDED)).isEqualTo(3);
    assertThat(attempts)
        .filteredOn(a -> a.stage() == Stage.BUDGET_DENIED)
        .allSatisfy(a -> assertThat(a.detail()).isEqualTo("COMPANY_LIMIT_EXCEEDED"));
    providerMatches(attempts, provider);
    assertThat(world.providerRefundTotal(all)).isEqualTo(9_000);
    assertThat(
            world.single(
                "select coalesce(sum(consumed_amount), 0) from fuzegate.budget_accounts"
                    + " where dimension = 'TENANT' and unit = 'MONEY_MINOR_UNITS'"))
        .isEqualTo(9_000);
    assertThat(world.accountsOverLimit()).isZero();
  }

  /**
   * AT-NET-02, adapted for LUW-P2. Before P2 this test let two requests for the same order reserve
   * before either sent, so the provider's If-Match version was the only thing that stopped the
   * second write (VERSION_MISMATCH). With P2 the second request cannot reserve while the first
   * holds its order and payment claims, so that provider-side path is no longer reachable through
   * the broker (it stays covered where the executor and provider are tested directly). The subject,
   * two concurrent requests for one order taking effect once, is kept and made deterministic: the
   * first reaches its send and is held there, the second is attempted meanwhile and is denied at
   * reservation, then the first sends. The provider records exactly one refund, the ledger consumes
   * exactly the winner's amount and holds nothing afterwards.
   */
  @Test
  @Tag("AT-NET-02")
  @Tag("AT-P2-03b")
  void concurrentConditionalWritesToOneOrderTakeEffectOnce() throws Exception {
    B2World world = new B2World("conditional", B2World.onlyBinding(Map.of()));
    Path bundles = world.baselineBundles();
    RefundWorker w1 = worker("worker-1", world, bundles);
    RefundWorker w2 = worker("worker-2", world, bundles);
    List<String> orders = world.orders(1, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    java.util.concurrent.CountDownLatch atSend = new java.util.concurrent.CountDownLatch(1);
    java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
    w1.beforeSend =
        () -> {
          try {
            atSend.countDown();
            if (!release.await(60, TimeUnit.SECONDS)) {
              throw new IllegalStateException("send never released");
            }
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
          }
        };
    java.util.concurrent.ExecutorService pool =
        java.util.concurrent.Executors.newSingleThreadExecutor();
    List<Attempt> attempts;
    try {
      java.util.concurrent.Future<Attempt> first =
          pool.submit(
              () ->
                  w1.attempt(task, "run-cw-1", orders.get(0), 2_000, "idem-" + UUID.randomUUID()));
      assertThat(atSend.await(60, TimeUnit.SECONDS)).as("the first reached its send").isTrue();
      Attempt second =
          w2.attempt(task, "run-cw-2", orders.get(0), 2_500, "idem-" + UUID.randomUUID());
      release.countDown();
      attempts = List.of(first.get(60, TimeUnit.SECONDS), second);
    } finally {
      release.countDown();
      pool.shutdownNow();
    }
    List<Map<String, Object>> provider = world.providerRefunds(orders);
    world.evidence(
        "conditional",
        evidence("2 requests for one order, the first held at its send", attempts, provider));

    assertThat(count(attempts, Stage.SUCCEEDED)).isEqualTo(1);
    assertThat(attempts)
        .filteredOn(a -> a.stage() == Stage.BUDGET_DENIED)
        .singleElement()
        .extracting(Attempt::detail)
        .isEqualTo("TARGET_REFUND_UNRESOLVED");
    providerMatches(attempts, provider);
    Attempt winner =
        attempts.stream().filter(a -> a.stage() == Stage.SUCCEEDED).findFirst().orElseThrow();
    assertThat(provider).hasSize(1);
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "consumed_amount"))
        .isEqualTo(winner.minor());
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "reserved_amount")).isZero();
  }

  // --------------------------------------------------------------------- V8 under concurrency

  /** A READY refund action bound to the task, written by the owning role (a rogue's target). */
  private static String readyRogueAction(B2World world, TaskContract task) throws SQLException {
    String actionId = "act-rogue-" + UUID.randomUUID();
    String key = "idem-" + UUID.randomUUID();
    String digest = SampleContracts.ZERO_DIGEST.value();
    world.owner(
        "insert into fuzegate.actions (action_id, tenant_id, operation, request_id,"
            + " idempotency_key, request_digest, state) values (?, ?, 'refund.create', ?, ?, ?,"
            + " 'PROPOSED')",
        actionId,
        B2World.TENANT,
        "req-" + UUID.randomUUID(),
        key,
        digest);
    world.owner(
        "insert into fuzegate.idempotency_records (tenant_id, principal_id, workload_id,"
            + " operation, idempotency_key, request_digest, action_id, downstream_key,"
            + " created_at, resend_deadline, expires_at) values (?, ?, ?, 'refund.create', ?,"
            + " ?, ?, ?, now(), now() + interval '6 days', now() + interval '8 days')",
        B2World.TENANT,
        SampleContracts.INITIATOR.value(),
        SampleContracts.WORKLOAD.value(),
        key,
        digest,
        actionId,
        "fgk-" + UUID.randomUUID().toString().replace("-", ""));
    world.owner(
        "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = ?,"
            + " contract_digest = ?, lifecycle_generation = 2 where action_id = ?",
        digest,
        task.taskId().value(),
        task.contractVersion(),
        task.contractDigest().value(),
        actionId);
    for (String state : List.of("VALIDATED", "READY")) {
      world.owner(
          "update fuzegate.actions set state = ?, state_version = state_version + 1"
              + " where action_id = ?",
          state,
          actionId);
    }
    return actionId;
  }

  private static String rawReservation(Connection broker, String action) throws SQLException {
    String reservation = "rsv-rogue-" + UUID.randomUUID();
    B2World.exec(
        broker,
        "update fuzegate.actions set state = 'RESERVED', state_version = state_version + 1"
            + " where action_id = ?",
        action);
    B2World.exec(
        broker,
        "insert into fuzegate.reservations (reservation_id, action_id, tenant_id, task_id,"
            + " contract_version, contract_digest, root_task_id, state, expires_at,"
            + " canonical_body, run_id, principal_id, workload_id, lifecycle_generation,"
            + " max_attempts, task_deadline) select ?, action_id, tenant_id, task_id,"
            + " contract_version, contract_digest, task_id, 'HELD', now() + interval '5 minutes',"
            + " '\\x7b7d'::bytea, 'run-rogue', ?, ?, lifecycle_generation, 1,"
            + " now() + interval '1 hour' from fuzegate.actions where action_id = ?",
        reservation,
        SampleContracts.INITIATOR.value(),
        SampleContracts.WORKLOAD.value(),
        action);
    return reservation;
  }

  private static void rawLedger(Connection broker, String reservation) throws SQLException {
    B2World.exec(
        broker,
        "insert into fuzegate.side_effect_ledger (action_id, reservation_id, tenant_id,"
            + " root_task_id, task_id, contract_version, run_id, principal_id, workload_id,"
            + " operation, effect_class, capabilities, destination_id, recipient_digest,"
            + " amount_minor, currency, records, irreversible, status) select action_id,"
            + " reservation_id, tenant_id, root_task_id, task_id, contract_version, run_id,"
            + " principal_id, workload_id, 'refund.create', 'MONEY_MOVEMENT',"
            + " ARRAY['SPEND_MONEY'], 'dest-synthetic-payments', ?, 1000, 'USD', 1, true,"
            + " 'RESERVED' from fuzegate.reservations where reservation_id = ?",
        SampleContracts.ZERO_DIGEST.value(),
        reservation);
    // LUW-P2 (R1): a refund reservation commits only with its two target claims (V26).
    String suffix = UUID.randomUUID().toString().substring(0, 12);
    B2World.exec(
        broker,
        "select fuzegate.claim_refund_targets(r.reservation_id, r.action_id, r.tenant_id,"
            + " 'dest-synthetic-payments', ?, ?) from fuzegate.reservations r"
            + " where r.reservation_id = ?",
        "order-raw-" + suffix,
        "pay-raw-" + suffix,
        reservation);
  }

  private static void rawLine(
      Connection broker,
      String reservation,
      String account,
      String dimension,
      String unit,
      long amount,
      long limit)
      throws SQLException {
    B2World.exec(
        broker,
        "insert into fuzegate.reservation_lines (reservation_id, account_id, dimension, unit,"
            + " semantics, amount, effective_limit) values (?, ?, ?, ?, ?, ?, ?)",
        reservation,
        account,
        dimension,
        unit,
        unit.equals("IN_FLIGHT") ? "GAUGE" : unit.equals("COUNT") ? "REQUEST" : "CONSUMABLE",
        amount,
        limit);
  }

  private static String account(B2World world, String dimension, String key, String unit)
      throws SQLException {
    return (String)
        world
            .query(
                "select account_id from fuzegate.budget_accounts where dimension = ? and"
                    + " dim_key = ? and unit = ?",
                dimension,
                key,
                unit)
            .get(0)
            .get("account_id");
  }

  @Test
  @Tag("AT-BUD-05")
  @Tag("AT-BUD-04")
  void incompleteReservationsNeverCommitWhileLegitimateWorkersRace() throws Exception {
    B2World world = new B2World("v8_race", B2World.onlyBinding(Map.of()));
    Path bundles = world.baselineBundles();
    RefundWorker w1 = worker("worker-1", world, bundles);
    RefundWorker w2 = worker("worker-2", world, bundles);
    List<String> orders = world.orders(4, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    // Open the task's accounts first, the ledger's way.
    Attempt opener =
        w1.attempt(task, "run-v8-0", orders.get(0), 1_000, "idem-" + UUID.randomUUID());
    assertThat(opener.stage()).isEqualTo(Stage.SUCCEEDED);
    String taskRecipients = account(world, "TASK", task.taskId().value(), "RECIPIENTS");
    String rootRecipients = account(world, "ROOT_LINEAGE", task.taskId().value(), "RECIPIENTS");
    List<String> rogueActions = new ArrayList<>();
    for (int i = 0; i < 6; i++) {
      rogueActions.add(readyRogueAction(world, task));
    }
    List<Callable<Attempt>> tasks = new ArrayList<>();
    for (int i = 1; i < 4; i++) {
      RefundWorker w = i % 2 == 0 ? w1 : w2;
      String order = orders.get(i);
      String run = "run-v8-" + i;
      tasks.add(() -> w.attempt(task, run, order, 2_000, "idem-" + UUID.randomUUID()));
    }
    List<String> rogueOutcomes = new java.util.concurrent.CopyOnWriteArrayList<>();
    for (int i = 0; i < rogueActions.size(); i++) {
      String action = rogueActions.get(i);
      boolean zeroLines = i % 2 == 0;
      tasks.add(
          () -> {
            try (Connection broker = world.connect(DbRole.BROKER)) {
              broker.setAutoCommit(false);
              try {
                String r = rawReservation(broker, action);
                if (zeroLines) {
                  rawLine(broker, r, taskRecipients, "TASK", "RECIPIENTS", 0, 10);
                  rawLine(broker, r, rootRecipients, "ROOT_LINEAGE", "RECIPIENTS", 0, 10);
                }
                broker.commit();
                rogueOutcomes.add("COMMITTED " + action);
              } catch (SQLException e) {
                broker.rollback();
                rogueOutcomes.add(e.getSQLState() + " " + action);
              }
            }
            return null;
          });
    }
    List<Attempt> results = race(tasks);
    List<Attempt> legit = results.stream().filter(java.util.Objects::nonNull).toList();
    world.evidence(
        "v8-race",
        Map.of("legit", legit.stream().map(Attempt::evidence).toList(), "rogue", rogueOutcomes));

    assertThat(rogueOutcomes).hasSize(6).allSatisfy(o -> assertThat(o).startsWith("23514 "));
    assertThat(
            world.single(
                "select count(*) from fuzegate.reservations where action_id like 'act-rogue-%'"))
        .isZero();
    assertThat(count(legit, Stage.SUCCEEDED)).isEqualTo(3);
    // Every committed reservation of an effect has its ledger entry.
    assertThat(
            world.single(
                "select count(*) from fuzegate.reservations r left join"
                    + " fuzegate.side_effect_ledger l on l.reservation_id = r.reservation_id"
                    + " where l.reservation_id is null"))
        .isZero();
    assertThat(world.providerRefundTotal(orders)).isEqualTo(7_000);
    assertThat(world.accountsOverLimit()).isZero();
  }

  /**
   * ADR-0011 §4.2 residual, characterized (not endorsed): the database binds the TENANT, USER, RUN,
   * TASK and ROOT_LINEAGE keys of a line to its reservation, but not the TOOL and DESTINATION keys,
   * and it does not require the non-lineage lines at all. Raw broker SQL can therefore charge a
   * tool or destination line to another key's account, or leave the tenant money line out, and
   * still commit; the task and root-lineage ceilings keep holding. If this test starts failing
   * because the database binds those keys, update ADR-0011 and this test.
   */
  @Test
  @Tag("AT-BUD-01")
  void theDatabaseDoesNotBindToolOrDestinationKeysButLineageCeilingsStillHold() throws Exception {
    B2World world = new B2World("tool_destination", B2World.onlyBinding(Map.of()));
    Path bundles = world.baselineBundles();
    RefundWorker w1 = worker("worker-1", world, bundles);
    List<String> orders = world.orders(1, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(5_000, 5_000, 10, 10));
    Attempt opener =
        w1.attempt(task, "run-td-0", orders.get(0), 1_000, "idem-" + UUID.randomUUID());
    assertThat(opener.stage()).isEqualTo(Stage.SUCCEEDED);
    String taskKey = task.taskId().value();
    String taskRecipients = account(world, "TASK", taskKey, "RECIPIENTS");
    String rootRecipients = account(world, "ROOT_LINEAGE", taskKey, "RECIPIENTS");
    String taskMoney = account(world, "TASK", taskKey, "MONEY_MINOR_UNITS");
    String rootMoney = account(world, "ROOT_LINEAGE", taskKey, "MONEY_MINOR_UNITS");
    String realDestination = account(world, "DESTINATION", "dest-synthetic-payments", "IN_FLIGHT");
    String elsewhere = B2World.TENANT + "|DESTINATION|dest-elsewhere|IN_FLIGHT|-|ALL";
    world.owner(
        "insert into fuzegate.budget_accounts (account_id, tenant_id, dimension, dim_key, unit,"
            + " currency, period, limit_amount) values (?, ?, 'DESTINATION', 'dest-elsewhere',"
            + " 'IN_FLIGHT', '-', 'ALL', 4)",
        elsewhere,
        B2World.TENANT);

    // A complete lineage shape with the destination line charged elsewhere and no tenant money
    // line: the database accepts it (the residual).
    String misKeyed = readyRogueAction(world, task);
    try (Connection broker = world.connect(DbRole.BROKER)) {
      broker.setAutoCommit(false);
      String r = rawReservation(broker, misKeyed);
      rawLedger(broker, r);
      rawLine(broker, r, taskRecipients, "TASK", "RECIPIENTS", 1, 10);
      rawLine(broker, r, rootRecipients, "ROOT_LINEAGE", "RECIPIENTS", 1, 10);
      rawLine(broker, r, taskMoney, "TASK", "MONEY_MINOR_UNITS", 1_000, 5_000);
      rawLine(broker, r, rootMoney, "ROOT_LINEAGE", "MONEY_MINOR_UNITS", 1_000, 5_000);
      rawLine(broker, r, elsewhere, "DESTINATION", "IN_FLIGHT", 1, 4);
      broker.commit();
    }
    assertThat(world.reservationState(misKeyed)).isEqualTo("HELD");
    assertThat(
            world.single(
                "select reserved_amount from fuzegate.budget_accounts where account_id = ?",
                realDestination))
        .isZero();
    // The lineage ceiling still binds whatever the other lines say: 50.00 total, 10.00 + 10.00
    // used, a 40.00 line is refused by the database itself.
    String over = readyRogueAction(world, task);
    assertThatThrownBy(
            () -> {
              try (Connection broker = world.connect(DbRole.BROKER)) {
                broker.setAutoCommit(false);
                String r = rawReservation(broker, over);
                rawLedger(broker, r);
                rawLine(broker, r, taskRecipients, "TASK", "RECIPIENTS", 1, 10);
                rawLine(broker, r, rootRecipients, "ROOT_LINEAGE", "RECIPIENTS", 1, 10);
                rawLine(broker, r, taskMoney, "TASK", "MONEY_MINOR_UNITS", 4_000, 5_000);
              }
            })
        .isInstanceOf(SQLException.class)
        .hasMessageContaining("budget exceeded");
    world.evidence(
        "tool-destination",
        Map.of(
            "mis_keyed_destination_committed",
            world.reservationState(misKeyed),
            "real_destination_reserved",
            0,
            "lineage_over_ceiling",
            "refused (23514 budget exceeded)"));
    assertThat(world.accountsOverLimit()).isZero();
  }
}
