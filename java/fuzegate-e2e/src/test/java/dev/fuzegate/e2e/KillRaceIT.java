package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ReceiptSource;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 11 kill races at deterministic barriers (real PostgreSQL, the production dispatcher and
 * containment classes, the synthetic provider's own records as the oracle): a kill before the
 * fence, after the fence's commit, after the executor's last pre-send check, and during a remote
 * asynchronous job. The ordering point is the fence (row locks on the kill switch and the run); the
 * pre-send check narrows the window; a kill after it cannot recall the request, whose effect is
 * reported, never hidden. The in-flight window is measured from the database's own clock (fence
 * time) to the provider's (same PostgreSQL server) effect time.
 */
@Tag("INV-10")
@Tag("GNG-07")
class KillRaceIT {

  private final List<AutoCloseable> open = new ArrayList<>();

  @AfterEach
  void close() throws Exception {
    for (AutoCloseable c : open.reversed()) {
      c.close();
    }
  }

  private DispatchHarness harness(String name) throws Exception {
    DispatchHarness h = new DispatchHarness(name, true);
    open.add(h);
    return h;
  }

  private ContainmentRig rig(DispatchHarness h) {
    ContainmentRig rig = new ContainmentRig(h);
    open.add(rig);
    return rig;
  }

  private static KillCoordinator.KillRequest tenantKill() {
    return new KillCoordinator.KillRequest(
        B2World.TENANT, Optional.empty(), "OPERATOR_HALT", false);
  }

  private static Map<String, Long> work(JsonObject report) {
    JsonObject work =
        (JsonObject)
            ((JsonObject) report.get("quiescence").orElseThrow()).get("work").orElseThrow();
    Map<String, Long> counts = new LinkedHashMap<>();
    work.members().forEach((k, v) -> counts.put(k, ((JsonInteger) v).value()));
    return counts;
  }

  private static String text(JsonObject o, String... path) {
    JsonValue v = o;
    for (String p : path) {
      v = ((JsonObject) v).get(p).orElseThrow();
    }
    return ((JsonString) v).value();
  }

  private static Timestamp fencedAt(DispatchHarness h, String actionId) throws SQLException {
    return (Timestamp)
        h.world
            .query(
                "select fenced_at from fuzegate.executor_dispatches where action_id = ?", actionId)
            .get(0)
            .get("fenced_at");
  }

  /** When the provider recorded the order's refund (its own clock: the same PostgreSQL server). */
  private static Timestamp providerCreatedAt(DispatchHarness h, String order) throws SQLException {
    try (Connection c =
            DriverManager.getConnection(
                h.world.p.db.jdbcUrl(PostgresFixture.PROVIDER_DATABASE),
                PostgresFixture.PROVIDER_ROLE,
                h.world.p.db.providerPassword());
        PreparedStatement s =
            c.prepareStatement("select created_at from provider.refunds where order_id = ?")) {
      s.setString(1, order);
      try (var r = s.executeQuery()) {
        r.next();
        return r.getTimestamp(1);
      }
    }
  }

  private static void providerOrder(DispatchHarness h, String order, boolean cancellable)
      throws SQLException {
    try (Connection c =
            DriverManager.getConnection(
                h.world.p.db.jdbcUrl(PostgresFixture.PROVIDER_DATABASE),
                PostgresFixture.PROVIDER_ROLE,
                h.world.p.db.providerPassword());
        PreparedStatement s =
            c.prepareStatement(
                "update provider.orders set settlement = 'ASYNC', job_cancellable = ?"
                    + " where order_id = ?")) {
      s.setBoolean(1, cancellable);
      s.setString(2, order);
      s.executeUpdate();
    }
  }

  /**
   * AT-KILL-01, AT-TASK-26: a kill that commits after the fence's commit but before the executor's
   * last check still stops the request: it is recorded as a pre-send refusal with no effect, the
   * provider never sees it, and the report classifies it as in flight at the cut and stopped before
   * send. A kill before the fence is refused before anything is sent.
   */
  @Test
  @Tag("AT-KILL-01")
  @Tag("AT-TASK-26")
  void aKillAfterTheFenceStopsTheRequestAtTheLastCheck() throws Exception {
    DispatchHarness h = harness("p11_race_fence");
    ContainmentRig rig = rig(h);
    List<String> orders = h.world.orders(2, 20_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed afterFence = h.committed(task, orders.get(0), 1_000, true);
    DispatchHarness.Committed beforeFence = h.committed(task, orders.get(1), 1_000, true);
    long accesses = h.accesses(orders.get(0));

    FaultingDataSource data =
        new FaultingDataSource("executor", h.world.dataSource(DbRole.EXECUTOR));
    FaultingDataSource.Rule barrier =
        data.schedule(
            FaultingDataSource.commitOf("fence_executor_dispatch"),
            FaultingDataSource.Action.PAUSE_AFTER,
            1,
            1,
            null);
    RefundDispatcher executor = h.dispatcher(data);
    ExecutorService pool = Executors.newSingleThreadExecutor();
    DispatchResult result;
    Map<String, Object> kill;
    try {
      Future<DispatchResult> dispatch = pool.submit(() -> executor.dispatch(afterFence.order()));
      assertThat(barrier.awaitReached(60)).isTrue();
      kill = rig.killAndVerify(tenantKill());
      barrier.release();
      result = dispatch.get(60, TimeUnit.SECONDS);
    } finally {
      pool.shutdownNow();
    }
    assertThat(result).isInstanceOf(DispatchResult.Dispatched.class);
    DispatchResult.Dispatched d = (DispatchResult.Dispatched) result;
    assertThat(d.receipt().outcome()).isEqualTo(ExecutionOutcome.FAILED_NO_EFFECT);
    assertThat(d.receipt().source()).isEqualTo(ReceiptSource.EXECUTOR_PRE_SEND_CHECK);
    assertThat(d.recorded()).isTrue();
    assertThat(h.refunds(orders.get(0))).isEmpty();
    // Only the read-only re-resolution before the fence reached the provider for this order.
    assertThat(h.accesses(orders.get(0)) - accesses).isEqualTo(1);
    // Before the fence: refused, never sent (the kill's revocation already voided the grant, so
    // the durable checks refuse it even before the kill-state check would).
    assertThat(h.dispatcher().dispatch(beforeFence.order()))
        .isInstanceOfSatisfying(
            DispatchResult.Refused.class,
            r ->
                assertThat(r.reason())
                    .isIn(DispatchRefusal.KILLED, DispatchRefusal.GRANT_NOT_CURRENT));
    assertThat(h.refunds(orders.get(1))).isEmpty();

    // The kill's own report, verified after the pre-send refusal was recorded.
    JsonObject report =
        rig.coordinator
            .verify(((KillCoordinator.Engagement) kill.get("engagement")).killId())
            .orElseThrow();
    Map<String, Long> work = work(report);
    assertThat(work)
        .containsEntry("stopped_before_send", 1L)
        .containsEntry("queued_prevented", 1L)
        .containsEntry("dispatched_after_cut", 0L)
        .containsEntry("in_flight_outcome_pending", 0L);
    assertThat(text(report, "quiescence", "verdict")).isEqualTo("QUIESCENT");
    assertThat(rig.actuator.calls)
        .anyMatch(c -> c.startsWith("cut"))
        .anyMatch(c -> c.startsWith("stop"));
    h.world.evidence(
        "kill-after-fence",
        Map.of("refusal", d.receipt().source().wire(), "work", work, "events", data.events()));
  }

  /**
   * The honest race bound: a kill that commits after the executor's last check cannot recall the
   * request. Its effect happens at the provider after the kill committed; the report shows it as in
   * flight at the cut and completed (uncancellable). The window from the fence to the provider's
   * effect is measured over eight ordinary dispatches on the same database clock.
   */
  @Test
  @Tag("AT-KILL-06")
  @Tag("AT-KILL-07")
  @Tag("TINV-13")
  void aKillAfterTheLastCheckCannotRecallTheRequestAndItsEffectIsReported() throws Exception {
    DispatchHarness h = harness("p11_race_inflight");
    ContainmentRig rig = rig(h);
    // The task allows ten effects: eight measured dispatches and the late one.
    List<String> orders = h.world.orders(9, 60_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);

    // The measured window: fence (database clock) to the provider's effect (same server).
    RefundDispatcher plain = h.dispatcher();
    List<Long> windows = new ArrayList<>();
    for (int i = 1; i <= 8; i++) {
      DispatchHarness.Committed c = h.committed(task, orders.get(i), 1_000, true);
      assertThat(plain.dispatch(c.order())).isInstanceOf(DispatchResult.Dispatched.class);
      Timestamp fenced = fencedAt(h, c.actionId());
      windows.add(
          Duration.between(fenced.toInstant(), providerCreatedAt(h, orders.get(i)).toInstant())
              .toMillis());
    }

    DispatchHarness.Committed late = h.committed(task, orders.get(0), 1_000, true);
    FaultingDataSource data =
        new FaultingDataSource("executor", h.world.dataSource(DbRole.EXECUTOR));
    FaultingDataSource.Rule barrier =
        data.schedule("presend_check", FaultingDataSource.Action.PAUSE_AFTER, 1, 1, null);
    RefundDispatcher executor = h.dispatcher(data);
    ExecutorService pool = Executors.newSingleThreadExecutor();
    DispatchResult result;
    Map<String, Object> kill;
    try {
      Future<DispatchResult> dispatch = pool.submit(() -> executor.dispatch(late.order()));
      assertThat(barrier.awaitReached(60)).isTrue();
      kill = rig.killAndVerify(tenantKill());
      barrier.release();
      result = dispatch.get(60, TimeUnit.SECONDS);
    } finally {
      pool.shutdownNow();
    }
    assertThat(result).isInstanceOf(DispatchResult.Dispatched.class);
    assertThat(((DispatchResult.Dispatched) result).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    // The provider's own record: exactly one refund, made after the kill committed.
    assertThat(h.refunds(orders.get(0))).hasSize(1);
    KillCoordinator.Engagement e = (KillCoordinator.Engagement) kill.get("engagement");
    Timestamp fenced = fencedAt(h, late.actionId());
    assertThat(fenced.toInstant()).isBefore(e.engagedAt().orElseThrow());
    JsonObject report = rig.coordinator.verify(e.killId()).orElseThrow();
    assertThat(work(report))
        .containsEntry("in_flight_completed_uncancellable", 1L)
        .containsEntry("dispatched_after_cut", 0L);
    long max = windows.stream().mapToLong(Long::longValue).max().orElseThrow();
    // The provider enforces the request deadline taken before the fence (Phase 10).
    assertThat(max).isLessThan(RefundDispatcher.SEND_WINDOW.toMillis());
    Map<String, Object> evidence = new LinkedHashMap<>();
    evidence.put("fence_to_effect_ms", windows);
    evidence.put("fence_to_effect_max_ms", max);
    evidence.put("send_window_bound_ms", RefundDispatcher.SEND_WINDOW.toMillis());
    evidence.put("kill_engaged_at", e.engagedAt().orElseThrow().toString());
    evidence.put("late_fenced_at", fenced.toInstant().toString());
    evidence.put("late_work", work(report));
    h.world.evidence("kill-in-flight-window", evidence);
  }

  /**
   * AT-KILL-05, AT-KILL-07: a kill during remote asynchronous execution cancels recorded provider
   * jobs by id through the executor (its own credential): a cancellable job is cancelled and the
   * provider's lookup confirms it has no effect; an uncancellable one is reported uncancellable and
   * stays held. The provider's own records are the oracle.
   */
  @Test
  @Tag("AT-KILL-05")
  @Tag("AT-KILL-06")
  @Tag("AT-KILL-07")
  @Tag("GNG-08")
  @Tag("GNG-09")
  void aKillCancelsRecordedJobsByIdAndReportsUncancellableOnes() throws Exception {
    DispatchHarness h = harness("p11_race_jobs");
    ContainmentRig rig = rig(h);
    List<String> orders = h.world.orders(2, 20_000, DispatchHarness.CUSTOMER);
    providerOrder(h, orders.get(0), true);
    providerOrder(h, orders.get(1), false);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed cancellable = h.committed(task, orders.get(0), 1_000, true);
    DispatchHarness.Committed stuck = h.committed(task, orders.get(1), 1_000, true);
    RefundDispatcher executor = h.dispatcher();
    for (DispatchHarness.Committed c : List.of(cancellable, stuck)) {
      DispatchResult r = executor.dispatch(c.order());
      assertThat(((DispatchResult.Dispatched) r).receipt().outcome())
          .isEqualTo(ExecutionOutcome.UNKNOWN);
    }
    assertThat(
            h.world.single("select count(*) from fuzegate.provider_jobs where status = 'PENDING'"))
        .isEqualTo(2L);

    Map<String, Object> kill = rig.killAndVerify(tenantKill());
    JsonObject report = (JsonObject) kill.get("report");
    assertThat(work(report))
        .containsEntry("cancellation_confirmed", 1L)
        .containsEntry("uncancellable", 1L)
        .containsEntry("dispatched_after_cut", 0L);
    assertThat(text(report, "quiescence", "verdict")).isEqualTo("QUIESCENT_WITH_RESIDUAL_EFFECTS");
    // The blast radius: destinations, data classes, credentials and the unresolved effect.
    JsonObject q = (JsonObject) report.get("quiescence").orElseThrow();
    assertThat(q.get("destinations").orElseThrow().toString()).contains("dest-synthetic-payments");
    assertThat(q.get("data_classes").orElseThrow().toString()).contains("PAYMENT", "CUSTOMER_PII");
    assertThat(q.get("unresolved_effects").orElseThrow().toString()).contains(stuck.actionId());
    assertThat(text(report, "credentials", "workload_identity"))
        .isEqualTo("KILL_GENERATION_MOVED_LEASE_WITHHELD");
    assertThat(text(report, "credentials", "provider_key")).isEqualTo("NOT_REQUESTED");
    // The provider's own records.
    assertThat(h.refunds(orders.get(0)))
        .singleElement()
        .satisfies(r -> assertThat(r.get("status")).isEqualTo("CANCELLED"));
    assertThat(h.refunds(orders.get(1)))
        .singleElement()
        .satisfies(r -> assertThat(r.get("status")).isEqualTo("PENDING"));
    // Holds are not released by the kill: both stay until reconciliation.
    for (DispatchHarness.Committed c : List.of(cancellable, stuck)) {
      assertThat(
              h.world
                  .query(
                      "select state from fuzegate.reservations where action_id = ?", c.actionId())
                  .get(0)
                  .get("state"))
          .isIn("HELD", "HELD_UNKNOWN");
    }
    assertThat(
            h.world.query(
                "select reason_code from fuzegate.containment_events where kind = 'JOB_CANCELLATION'"
                    + " order by seq"))
        .extracting(m -> m.get("reason_code"))
        .containsExactlyInAnyOrder("JOB_CANCELLED", "JOB_NOT_CANCELLABLE");
    h.world.evidence("kill-job-cancellation", Map.of("work", work(report)));
  }

  /**
   * AT-CRED-02, ADV-10: scoped rotation of the possibly exposed provider key, performed by the
   * executor (the only holder), requested by the supervisor with its own token: the provider
   * accepts only the new key, so a request with the old key is refused with no effect. The
   * supervisor never sees either key. A broker service token cannot call the containment route.
   */
  @Test
  @Tag("AT-CRED-02")
  @Tag("ADV-10")
  void containmentRotatesTheProviderKeyInsideTheExecutor() throws Exception {
    DispatchHarness h = harness("p11_rotation");
    ContainmentRig rig = rig(h);
    List<String> orders = h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed c = h.committed(task, orders.get(0), 1_000, true);
    String original = h.world.p.executorProviderKey;
    try {
      assertThat(rig.executorContainment().rotateCredential("dest-synthetic-payments"))
          .isEqualTo("ROTATED");
      assertThat(rig.credentials.version()).isEqualTo("contained-rotation-v1");
      // The executor's old (file) key is refused by the provider: nothing is sent.
      DispatchResult old = h.dispatcher().dispatch(c.order());
      assertThat(old).isInstanceOf(DispatchResult.Refused.class);
      assertThat(h.refunds(orders.get(0))).isEmpty();
      assertThat(
              h.world.p.providerLog().stream()
                  .filter(e -> "UNAUTHENTICATED".equals(e.get("outcome")))
                  .count())
          .isPositive();
      // A token that is not the supervisor's is refused by the containment route.
      byte[] body =
          "{\"destination_id\":\"dest-synthetic-payments\"}"
              .getBytes(java.nio.charset.StandardCharsets.UTF_8);
      assertThat(rig.gateway.rotateCredential("not-a-token", body).status()).isEqualTo(401);
    } finally {
      // TEST-ONLY provider reset: the shared synthetic provider accepts the original key again.
      try (Connection p =
              DriverManager.getConnection(
                  h.world.p.db.jdbcUrl(PostgresFixture.PROVIDER_DATABASE),
                  PostgresFixture.PROVIDER_ROLE,
                  h.world.p.db.providerPassword());
          PreparedStatement s =
              p.prepareStatement(
                  "insert into provider.executor_key_rotations (key_sha256)"
                      + " values (encode(sha256(convert_to(?, 'UTF8')), 'hex'))")) {
        s.setString(1, original);
        s.executeUpdate();
      }
    }
    h.world.evidence("kill-credential-rotation", Map.of("result", "ROTATED", "old_key", "REFUSED"));
  }
}
