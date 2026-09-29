package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.broker.policy.PolicyRuntime;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ReservationState;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.e2e.RefundWorker.Attempt;
import dev.fuzegate.e2e.RefundWorker.Prepared;
import dev.fuzegate.e2e.RefundWorker.Stage;
import dev.fuzegate.testing.DbRole;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint B2 fault injection, with reproducible schedules (recorded in {@code
 * target/b2-evidence}): database disconnects and lost commit replies around the reservation commit,
 * injected serialization failures and deadlocks, a real process crash of a separate JVM before and
 * after the reservation commits, and provider-side faults (reply lost after the effect, request
 * lost, redirect, DNS rebinding) through fixtures in front of the real synthetic provider. Every
 * assertion is about committed ledger state and the provider's own records.
 */
@Tag("INV-07")
@Tag("INV-04")
@Tag("FS-03")
@Tag("FS-08")
@Tag("AT-BUD-03")
class FaultInjectionIT {

  private final List<PolicyRuntime> runtimes = new ArrayList<>();
  private final List<AutoCloseable> closeables = new ArrayList<>();

  @AfterEach
  void close() throws Exception {
    runtimes.forEach(PolicyRuntime::close);
    for (AutoCloseable c : closeables) {
      c.close();
    }
  }

  private PolicyRuntime runtime(B2World world) throws Exception {
    PolicyRuntime runtime = world.policyRuntime(world.baselineBundles());
    runtimes.add(runtime);
    assertThat(runtime.ready()).isTrue();
    return runtime;
  }

  private RefundWorker worker(
      String name, B2World world, PolicyRuntime runtime, FaultingDataSource ledgerData) {
    return new RefundWorker(
        name,
        world,
        world.dataSource(DbRole.BROKER),
        ledgerData,
        runtime.decisions(),
        world.p.provider.baseUrl(),
        HostResolver.SYSTEM);
  }

  private static Prepared ready(RefundWorker w, TaskContract task, String order, long minor)
      throws Exception {
    Prepared prepared =
        w.prepare(
            task, task, "run-" + UUID.randomUUID(), order, minor, "idem-" + UUID.randomUUID(), 2);
    assertThat(prepared.stopped()).as("prepared to READY").isEmpty();
    return prepared;
  }

  private static long reservations(B2World world, Prepared p) throws Exception {
    return world.single(
        "select count(*) from fuzegate.reservations where action_id = ?", p.actionId());
  }

  // ------------------------------------------------------------- database faults (ledger)

  @Test
  @Tag("AT-BUD-01")
  void aDatabaseDisconnectInsideTheReservationCommitsNothingAndARetryReservesOnce()
      throws Exception {
    B2World world = new B2World("disconnect", B2World.onlyBinding(Map.of()));
    PolicyRuntime runtime = runtime(world);
    FaultingDataSource faults =
        new FaultingDataSource("worker-1-ledger", world.dataSource(DbRole.BROKER));
    faults.schedule(
        "insert into fuzegate.reservation_lines", FaultingDataSource.Action.DISCONNECT, 1, 1, null);
    RefundWorker w = worker("worker-1", world, runtime, faults);
    List<String> orders = world.orders(1, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    Prepared p = ready(w, task, orders.get(0), 2_000);

    assertThat(w.ledger.reserve(w.request(p)))
        .isEqualTo(
            new JdbcBudgetLedger.Denied(
                dev.fuzegate.domain.budget.BudgetRejection.BUDGET_UNAVAILABLE));
    assertThat(reservations(world, p)).isZero();
    assertThat(w.currentState(p.actionId())).isEqualTo("READY");
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "reserved_amount")).isZero();

    assertThat(w.ledger.reserve(w.request(p))).isInstanceOf(JdbcBudgetLedger.Reserved.class);
    assertThat(w.ledger.reserve(w.request(p))).isInstanceOf(JdbcBudgetLedger.AlreadyReserved.class);
    Attempt done = w.dispatch(p);
    assertThat(done.stage()).isEqualTo(Stage.SUCCEEDED);
    assertThat(reservations(world, p)).isEqualTo(1);
    assertThat(world.providerRefunds(orders)).hasSize(1);
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "consumed_amount")).isEqualTo(2_000);
    world.evidence("disconnect", Map.of("schedule", faults.schedule(), "events", faults.events()));
  }

  @Test
  void aLostCommitReplyLeavesExactlyOneReservationThatARetryFinds() throws Exception {
    B2World world = new B2World("lost_reply", B2World.onlyBinding(Map.of()));
    PolicyRuntime runtime = runtime(world);
    FaultingDataSource faults =
        new FaultingDataSource("worker-1-ledger", world.dataSource(DbRole.BROKER));
    faults.schedule(FaultingDataSource.COMMIT, FaultingDataSource.Action.LOSE_REPLY, 1, 1, null);
    RefundWorker w = worker("worker-1", world, runtime, faults);
    List<String> orders = world.orders(1, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    Prepared p = ready(w, task, orders.get(0), 2_000);

    // The commit happened; the caller only saw a failure.
    assertThat(w.ledger.reserve(w.request(p))).isInstanceOf(JdbcBudgetLedger.Denied.class);
    assertThat(world.reservationState(p.actionId())).isEqualTo("HELD");
    assertThat(w.currentState(p.actionId())).isEqualTo("RESERVED");
    // A retry finds it instead of reserving again.
    assertThat(w.ledger.reserve(w.request(p)))
        .isInstanceOf(JdbcBudgetLedger.AlreadyReserved.class)
        .extracting(r -> ((JdbcBudgetLedger.AlreadyReserved) r).state())
        .isEqualTo(ReservationState.HELD);
    assertThat(w.dispatch(p).stage()).isEqualTo(Stage.SUCCEEDED);
    assertThat(reservations(world, p)).isEqualTo(1);
    assertThat(world.providerRefunds(orders)).hasSize(1);
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "consumed_amount")).isEqualTo(2_000);
    world.evidence("lost-reply", Map.of("schedule", faults.schedule(), "events", faults.events()));
  }

  @Test
  void serializationFailuresAndDeadlocksAreRetriedThenFailClosed() throws Exception {
    B2World world = new B2World("serialization", B2World.onlyBinding(Map.of()));
    PolicyRuntime runtime = runtime(world);
    List<String> orders = world.orders(3, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    Map<String, Object> evidence = new LinkedHashMap<>();
    // One transient failure of each kind: the ledger retries the whole transaction and reserves.
    for (String state : List.of("40001", "40P01")) {
      FaultingDataSource faults =
          new FaultingDataSource("ledger-" + state, world.dataSource(DbRole.BROKER));
      FaultingDataSource.Rule rule =
          faults.schedule("lock_budget_accounts", FaultingDataSource.Action.THROW, 1, 1, state);
      RefundWorker w = worker("worker-" + state, world, runtime, faults);
      Prepared p = ready(w, task, orders.get(state.equals("40001") ? 0 : 1), 1_000);
      assertThat(w.ledger.reserve(w.request(p))).isInstanceOf(JdbcBudgetLedger.Reserved.class);
      assertThat(rule.seen.get()).isEqualTo(2);
      assertThat(w.dispatch(p).stage()).isEqualTo(Stage.SUCCEEDED);
      evidence.put(state, faults.events());
    }
    // Persistent failures: every attempt (three) fails, nothing is committed, the answer denies.
    FaultingDataSource persistent =
        new FaultingDataSource("ledger-persistent", world.dataSource(DbRole.BROKER));
    FaultingDataSource.Rule rule =
        persistent.schedule(
            "lock_budget_accounts", FaultingDataSource.Action.THROW, 1, 1_000, "40001");
    RefundWorker w = worker("worker-persistent", world, runtime, persistent);
    Prepared p = ready(w, task, orders.get(2), 1_000);
    assertThat(w.ledger.reserve(w.request(p)))
        .isEqualTo(
            new JdbcBudgetLedger.Denied(
                dev.fuzegate.domain.budget.BudgetRejection.BUDGET_UNAVAILABLE));
    assertThat(rule.seen.get()).isEqualTo(3);
    assertThat(reservations(world, p)).isZero();
    assertThat(w.currentState(p.actionId())).isEqualTo("READY");
    evidence.put("persistent", persistent.events());
    world.evidence("serialization", evidence);
    assertThat(world.providerRefunds(orders)).hasSize(2);
    assertThat(world.accountsOverLimit()).isZero();
  }

  // --------------------------------------------------------------- real process crashes

  /** Runs {@link CrashChild} in its own JVM, waits until it parks at {@code point}, kills it. */
  private static List<String> crashAt(B2World world, Prepared p, String point) throws Exception {
    Path action = Files.createTempFile("b2-action", ".json");
    Files.write(action, CanonicalJson.bytes(p.action().toJson()));
    String java =
        ProcessHandle.current()
            .info()
            .command()
            .orElse(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    ProcessBuilder builder =
        new ProcessBuilder(
            java,
            "-Xmx128m",
            "-cp",
            System.getProperty("java.class.path"),
            CrashChild.class.getName(),
            world.p.db.jdbcUrl(world.database),
            DbRole.BROKER.roleName(),
            point,
            action.toString(),
            p.resolved().snapshot().recipient().value());
    builder.environment().put("FG_B2_DB_PASSWORD", world.p.db.password(DbRole.BROKER));
    builder.redirectErrorStream(true);
    Process child = builder.start();
    List<String> output = new ArrayList<>();
    try (BufferedReader out =
        new BufferedReader(new InputStreamReader(child.getInputStream(), StandardCharsets.UTF_8))) {
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(120);
      String line;
      while (System.nanoTime() < deadline && (line = out.readLine()) != null) {
        output.add(line);
        if (line.equals("AT " + point)) {
          child.destroyForcibly(); // a real crash at the fault point
          break;
        }
      }
    } finally {
      child.destroyForcibly();
      child.waitFor(30, TimeUnit.SECONDS);
      Files.deleteIfExists(action);
    }
    assertThat(output).as("child reached " + point).contains("AT " + point);
    return output;
  }

  @Test
  void aProcessCrashBeforeTheReservationCommitsLeavesNothingAndAfterItLeavesOne() throws Exception {
    B2World world = new B2World("crash", B2World.onlyBinding(Map.of()));
    PolicyRuntime runtime = runtime(world);
    RefundWorker w =
        worker(
            "worker-1",
            world,
            runtime,
            new FaultingDataSource("unused", world.dataSource(DbRole.BROKER)));
    List<String> orders = world.orders(2, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    Map<String, Object> evidence = new LinkedHashMap<>();

    // Crash while the reservation transaction is complete but uncommitted.
    Prepared before = ready(w, task, orders.get(0), 2_000);
    evidence.put("before_commit", crashAt(world, before, "BEFORE_COMMIT"));
    // The dead session's transaction is rolled back by PostgreSQL; the next worker reserves.
    assertThat(w.ledger.reserve(w.request(before))).isInstanceOf(JdbcBudgetLedger.Reserved.class);
    assertThat(reservations(world, before)).isEqualTo(1);
    assertThat(w.dispatch(before).stage()).isEqualTo(Stage.SUCCEEDED);

    // Crash right after the commit, before the process could report it.
    Prepared after = ready(w, task, orders.get(1), 2_000);
    evidence.put("after_commit", crashAt(world, after, "AFTER_COMMIT"));
    assertThat(world.reservationState(after.actionId())).isEqualTo("HELD");
    assertThat(w.ledger.reserve(w.request(after)))
        .isInstanceOf(JdbcBudgetLedger.AlreadyReserved.class);
    assertThat(w.dispatch(after).stage()).isEqualTo(Stage.SUCCEEDED);
    assertThat(reservations(world, after)).isEqualTo(1);

    assertThat(world.providerRefunds(orders)).hasSize(2);
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "consumed_amount")).isEqualTo(4_000);
    assertThat(world.accountsOverLimit()).isZero();
    world.evidence("crash", evidence);
  }

  // ------------------------------------------------------------------- provider faults

  private RefundWorker proxied(B2World world, PolicyRuntime runtime, ProviderProxy proxy) {
    return new RefundWorker(
        "worker-proxied",
        world,
        world.dataSource(DbRole.BROKER),
        world.dataSource(DbRole.BROKER),
        runtime.decisions(),
        proxy.baseUrl(),
        HostResolver.SYSTEM);
  }

  private static long providerRefundRequests(B2World world, String order) {
    return world.providerLog(order).stream()
        .filter(e -> "REFUND".equals(e.get("resource_kind")) && "POST".equals(e.get("method")))
        .count();
  }

  @Test
  @Tag("AT-RECON-01")
  @Tag("AT-RECON-03")
  void anUnknownOutcomeStaysHeldThroughItsTtlUntilAuthoritativeReconciliation() throws Exception {
    B2World world = new B2World("unknown", B2World.onlyBinding(Map.of()));
    PolicyRuntime runtime = runtime(world);
    ProviderProxy proxy = new ProviderProxy(world.p.provider.baseUrl());
    closeables.add(proxy);
    RefundWorker w = proxied(world, runtime, proxy);
    List<String> orders = world.orders(2, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));

    // The provider makes the refund, but the reply is lost: UNKNOWN.
    proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
    String key = "idem-" + UUID.randomUUID();
    Attempt effect = w.attempt(task, "run-u-1", orders.get(0), 2_000, key);
    assertThat(effect.stage()).isEqualTo(Stage.UNKNOWN);
    assertThat(world.providerRefunds(List.of(orders.get(0)))).hasSize(1);
    // A retry of the same request never sends again.
    assertThat(w.attempt(task, "run-u-2", orders.get(0), 2_000, key).stage())
        .isEqualTo(Stage.IDEMPOTENT_REPLAY);

    // The request is lost before the provider: UNKNOWN too, and no effect.
    proxy.writes = ProviderProxy.Mode.DROP_REQUEST;
    Attempt none = w.attempt(task, "run-u-3", orders.get(1), 1_500, "idem-" + UUID.randomUUID());
    assertThat(none.stage()).isEqualTo(Stage.UNKNOWN);
    assertThat(world.providerRefunds(List.of(orders.get(1)))).isEmpty();

    // Every TTL passes: neither hold is reclaimed.
    world.expireReservations(task);
    assertThat(w.ledger.expireStale(100)).isZero();
    assertThat(world.reservationState(effect.actionId().orElseThrow())).isEqualTo("HELD_UNKNOWN");
    assertThat(world.reservationState(none.actionId().orElseThrow())).isEqualTo("HELD_UNKNOWN");
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "reserved_amount")).isEqualTo(3_500);

    // Authoritative reconciliation from the provider's record of each downstream key.
    proxy.writes = ProviderProxy.Mode.PASS;
    assertThat(w.reconcile(effect)).isEqualTo("SETTLED");
    assertThat(w.reconcile(none)).isEqualTo("RELEASED");
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "consumed_amount")).isEqualTo(2_000);
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "reserved_amount")).isZero();
    assertThat(world.providerRefunds(orders)).hasSize(1);
    world.evidence(
        "unknown",
        Map.of(
            "schedule",
            "reply dropped after effect; request dropped; TTL back-dated; reconcile",
            "proxy",
            proxy.seen()));
  }

  @Test
  @Tag("AT-NET-02")
  @Tag("ADV-03")
  void aProviderRedirectOnARefundIsNeverFollowedAndIsHeldUntilReconciled() throws Exception {
    B2World world = new B2World("redirect", B2World.onlyBinding(Map.of()));
    PolicyRuntime runtime = runtime(world);
    ProviderProxy proxy = new ProviderProxy(world.p.provider.baseUrl());
    closeables.add(proxy);
    RefundWorker w = proxied(world, runtime, proxy);
    List<String> orders = world.orders(1, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    proxy.writes = ProviderProxy.Mode.REDIRECT;

    Attempt redirected =
        w.attempt(task, "run-r-1", orders.get(0), 2_000, "idem-" + UUID.randomUUID());
    assertThat(redirected.stage()).isEqualTo(Stage.UNKNOWN);
    assertThat(redirected.detail()).isEqualTo("REDIRECT_REFUSED");
    // The redirect target (the real provider) never received the write or the credential.
    assertThat(providerRefundRequests(world, orders.get(0))).isZero();
    assertThat(world.providerRefunds(orders)).isEmpty();
    proxy.writes = ProviderProxy.Mode.PASS;
    assertThat(w.reconcile(redirected)).isEqualTo("RELEASED");
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "consumed_amount")).isZero();
    world.evidence("redirect", Map.of("proxy", proxy.seen()));
  }

  @Test
  @Tag("AT-NET-02")
  @Tag("ADV-03")
  void dnsRebindingAtSendTimeReachesNoProviderAndReleasesTheHold() throws Exception {
    B2World world = new B2World("rebinding", B2World.onlyBinding(Map.of()));
    PolicyRuntime runtime = runtime(world);
    RefundWorker resolverSide =
        worker(
            "worker-1",
            world,
            runtime,
            new FaultingDataSource("unused", world.dataSource(DbRole.BROKER)));
    List<String> orders = world.orders(2, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    // The executor side reaches the provider by name; the name now points elsewhere.
    AtomicReference<String> answer = new AtomicReference<>("169.254.169.254");
    AtomicInteger lookups = new AtomicInteger();
    HostResolver rebinding =
        host -> {
          lookups.incrementAndGet();
          return List.of(InetAddress.ofLiteral(answer.get()));
        };
    int port = URI.create(world.p.provider.baseUrl()).getPort();
    RefundWorker executorSide =
        new RefundWorker(
            "worker-executor",
            world,
            world.dataSource(DbRole.BROKER),
            world.dataSource(DbRole.BROKER),
            runtime.decisions(),
            "http://payments.b2.internal:" + port,
            rebinding);
    Map<String, Object> evidence = new LinkedHashMap<>();
    int i = 0;
    for (String target : List.of("169.254.169.254", "10.0.0.7")) {
      answer.set(target);
      Prepared p = ready(resolverSide, task, orders.get(i++), 1_000);
      assertThat(resolverSide.ledger.reserve(resolverSide.request(p)))
          .isInstanceOf(JdbcBudgetLedger.Reserved.class);
      Attempt sent = executorSide.dispatch(p);
      assertThat(sent.stage()).as(target).isEqualTo(Stage.NO_EFFECT);
      assertThat(sent.detail())
          .as(target)
          .isEqualTo(
              target.startsWith("169")
                  ? "NOT_SENT_METADATA_ADDRESS"
                  : "NOT_SENT_PRIVATE_ADDRESS_NOT_REGISTERED");
      assertThat(world.reservationState(p.actionId())).isEqualTo("RELEASED");
      evidence.put(target, sent.evidence());
    }
    assertThat(lookups.get()).isGreaterThanOrEqualTo(2);
    assertThat(world.providerRefunds(orders)).isEmpty();
    for (String order : orders) {
      assertThat(providerRefundRequests(world, order)).isZero();
    }
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "consumed_amount")).isZero();
    world.evidence("rebinding", evidence);
  }
}
