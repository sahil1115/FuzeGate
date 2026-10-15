package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.broker.identity.WorkloadAuthenticator;
import dev.fuzegate.broker.task.TaskAssignments;
import dev.fuzegate.broker.task.TaskStatuses;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskStatusView;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.WorkloadIdentity;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.testing.DbRole;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.http.HttpResponse;
import java.sql.Connection;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Kill-aware assigned-task status (ADR-0021 note): {@code GET /v1/tasks} reports {@code
 * accepts_actions} only while the task is ACTIVE and valid AND the caller's current authority holds
 * (run ACTIVE, tenant LIVE with a lease current at its generation, no restore fence). The task
 * lifecycle itself never changes. Real PostgreSQL; the broker's real controller on {@code
 * SdkBrokerHost}; kills through the supervisor's own {@code KillCoordinator} (the containment rig).
 * Each case except the positive control fails on the lifecycle-only report.
 */
@Tag("AT-SDK-07")
@Tag("TINV-05")
class AssignedTaskStatusIT {

  private static final String ISSUER = "https://operators.ts.test";
  private SdkWorld w;

  @AfterEach
  void close() throws Exception {
    if (w != null) {
      w.t.h.world.owner(
          "grant execute on function fuzegate.kill_lease_current(text, bigint)"
              + " to fuzegate_broker");
      w.close();
    }
  }

  private String start(String name, String run) throws Exception {
    w = new SdkWorld(name, SdkWorld.CONSOLE_ORIGIN, false);
    w.t.h.run(run);
    TaskContract task = w.t.task(w.t.orders(2, 10_000), Duration.ofDays(2), false);
    w.t.h.bind(task, run);
    return task.taskId().value();
  }

  private HttpResponse<String> tasks(String run) {
    return w.rawGet(w.host.localUrl(), w.token(run), "/v1/tasks");
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> only(HttpResponse<String> r) {
    assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
    List<Map<String, Object>> listed =
        (List<Map<String, Object>>) SdkWorld.map(r.body()).get("tasks");
    assertThat(listed).hasSize(1);
    return listed.get(0);
  }

  private String lifecycle(String task) throws Exception {
    return (String)
        w.t
            .h
            .world
            .query("select lifecycle_state from fuzegate.tasks where task_id = ?", task)
            .get(0)
            .get("lifecycle_state");
  }

  private HttpResponse<String> propose(String run, String task, String key) throws Exception {
    String order = w.t.orders(1, 10_000).get(0);
    String body =
        SdkWorld.JSON.writeValueAsString(
            Map.of(
                "schema_version",
                "fuzegate.action-proposal.v1",
                "action",
                "refund.create",
                "request_id",
                "req-" + key,
                "idempotency_key",
                key,
                "task_ref",
                task,
                "arguments",
                Map.of(
                    "order_id",
                    order,
                    "amount",
                    Map.of("minor_units", 1_000, "currency", "USD"),
                    "reason_code",
                    "DAMAGED")));
    return w.rawPost(w.host.localUrl(), w.token(run), body);
  }

  private void operators() throws Exception {
    w.t.h.world.owner(
        "insert into fuzegate.operators (issuer, subject, tenant_id, operator_id, may_kill,"
            + " may_recover, status) values (?, 'bob-lead', ?, 'op-bob', false, true, 'ACTIVE')",
        ISSUER,
        B2World.TENANT);
  }

  /** AT-TS-01: positive control. An ACTIVE, valid task with a current lease accepts actions. */
  @Test
  @Tag("AT-TS-01")
  void anActiveTaskWithCurrentAuthorityAcceptsActions() throws Exception {
    String task = start("ts_positive", "run-ts-ok");
    Map<String, Object> view = only(tasks("run-ts-ok"));
    assertThat(view).containsEntry("task_id", task).containsEntry("state", "ACTIVE");
    assertThat(view).containsEntry("accepts_actions", true);
  }

  /**
   * AT-TS-02: after a tenant kill through the supervisor's coordinator, the lifecycle stays ACTIVE
   * but the status no longer accepts actions, although the old lease is still unexpired; a new
   * action is denied. After the human recovery path and a renewed lease, it accepts again.
   */
  @Test
  @Tag("AT-TS-02")
  @Tag("AT-KILL-01")
  void aTenantKillStopsTheStatusAcceptingWhileTheLifecycleStaysActive() throws Exception {
    String task = start("ts_tenant_kill", "run-ts-kill");
    operators();
    assertThat(only(tasks("run-ts-kill"))).containsEntry("accepts_actions", true);
    Map<String, Object> killed =
        w.r.rig.killAndVerify(
            new KillCoordinator.KillRequest(
                B2World.TENANT, Optional.empty(), "TS_OPERATOR_HALT", false));
    long generation =
        ((KillCoordinator.Engagement) killed.get("engagement")).generation().orElseThrow();
    assertThat(
            w.t.h.world.single(
                "select count(*) from fuzegate.kill_leases where tenant_id = ?"
                    + " and expires_at > clock_timestamp()",
                B2World.TENANT))
        .as("the old lease is still unexpired")
        .isEqualTo(1L);
    Map<String, Object> view = only(tasks("run-ts-kill"));
    assertThat(view).containsEntry("state", "ACTIVE").containsEntry("accepts_actions", false);
    assertThat(lifecycle(task)).isEqualTo("ACTIVE");
    HttpResponse<String> denied = propose("run-ts-kill", task, "idem-ts-after-kill");
    assertThat(denied.statusCode()).as(denied.body()).isEqualTo(503);
    assertThat(SdkWorld.map(denied.body())).containsEntry("error_code", "ACTION_UNAVAILABLE");

    Map<String, Object> recovered =
        w.r.rig.coordinator.recover(
            ISSUER, "bob-lead", B2World.TENANT, generation, "INCIDENT_CLOSED");
    assertThat(recovered.get("outcome")).as(recovered.toString()).isEqualTo("RECOVERED");
    w.t.h.renewLeases();
    assertThat(only(tasks("run-ts-kill"))).containsEntry("accepts_actions", true);
    assertThat(lifecycle(task)).isEqualTo("ACTIVE");
  }

  /**
   * AT-TS-03: a LIVE tenant whose lease expired does not report accepting; a renewal restores it.
   */
  @Test
  @Tag("AT-TS-03")
  @Tag("AT-KILL-02")
  void aLiveTenantWithAnExpiredLeaseDoesNotAccept() throws Exception {
    start("ts_expired_lease", "run-ts-lease");
    w.t.h.leasing(false);
    try (var c = w.t.h.world.connect(DbRole.SUPERVISOR)) {
      B2World.exec(
          c, "select fuzegate.renew_kill_leases('test-lease-fixture', 5, array[]::text[])");
    }
    Thread.sleep(6_000);
    assertThat(only(tasks("run-ts-lease"))).containsEntry("accepts_actions", false);
    w.t.h.leasing(true);
    assertThat(only(tasks("run-ts-lease"))).containsEntry("accepts_actions", true);
  }

  /**
   * AT-TS-04: when the current-authority read fails (TEST-ONLY fault: the broker role loses EXECUTE
   * on {@code kill_lease_current} only), the status is the existing sanitized 503, never a positive
   * report; with the grant back it is 200 again.
   */
  @Test
  @Tag("AT-TS-04")
  void anUnavailableAuthorityReadNeverReportsAccepting() throws Exception {
    start("ts_unavailable", "run-ts-down");
    w.t.h.world.owner(
        "revoke execute on function fuzegate.kill_lease_current(text, bigint) from fuzegate_broker");
    HttpResponse<String> down = tasks("run-ts-down");
    assertThat(down.statusCode()).as(down.body()).isEqualTo(503);
    assertThat(down.body()).contains("SERVICE_UNAVAILABLE").doesNotContain("accepts_actions");
    w.t.h.world.owner(
        "grant execute on function fuzegate.kill_lease_current(text, bigint) to fuzegate_broker");
    assertThat(only(tasks("run-ts-down"))).containsEntry("accepts_actions", true);
  }

  /**
   * AT-TS-05: a run revoked through the supervisor's run kill keeps the existing authentication
   * refusal at the public endpoint; a status read that authenticated before the revocation (stale
   * authority) never reports accepting.
   */
  @Test
  @Tag("AT-TS-05")
  @Tag("AT-KILL-01")
  void aRevokedRunIsRefusedAndAStaleAuthenticationNeverReportsAccepting() throws Exception {
    start("ts_run_revoked", "run-ts-rev");
    JdbcTemplate broker = new JdbcTemplate(w.t.h.world.dataSource(DbRole.BROKER));
    AuthenticatedRun authenticated =
        new WorkloadAuthenticator(
                new TokenVerifier(
                    w.issuer.profile(), w.issuer.trustRoot(), WorkloadIdentity.CLAIMS),
                broker)
            .authenticate(w.token("run-ts-rev"), Instant.now());
    TaskStatuses statuses = new TaskStatuses(new TaskAssignments(broker), Clock.systemUTC());
    assertThat(statuses.assigned(authenticated).tasks())
        .extracting(TaskStatusView::acceptsActions)
        .containsExactly(true);
    w.r.rig.killAndVerify(
        new KillCoordinator.KillRequest(
            B2World.TENANT, Optional.of("run-ts-rev"), "TS_RUN_STOP", false));
    HttpResponse<String> refused = tasks("run-ts-rev");
    assertThat(refused.statusCode()).as(refused.body()).isEqualTo(401);
    assertThat(SdkWorld.map(refused.body())).containsEntry("error_code", "UNAUTHENTICATED");
    assertThat(statuses.assigned(authenticated).tasks())
        .extracting(TaskStatusView::acceptsActions)
        .containsExactly(false);
  }

  /**
   * AT-TS-06: while a restore fence is up (TEST-ONLY fixture: the owning role starts a new fenced
   * epoch, as a declared restore would), the status never reports accepting.
   */
  @Test
  @Tag("AT-TS-06")
  void aRestoreFenceStopsTheStatusAccepting() throws Exception {
    start("ts_fenced", "run-ts-fence");
    assertThat(only(tasks("run-ts-fence"))).containsEntry("accepts_actions", true);
    w.t.h.world.owner(
        "update fuzegate.recovery_fence set epoch = epoch + 1, state = 'FENCED' where fence_id = 1");
    Map<String, Object> view = only(tasks("run-ts-fence"));
    assertThat(view).containsEntry("state", "ACTIVE").containsEntry("accepts_actions", false);
  }

  // ------------------------------------------------------------------------------------------
  // Follow-up: workload authority, a missing lease row, and what one status read observes
  // ------------------------------------------------------------------------------------------

  /**
   * TEST-ONLY barrier on the broker's JDBC statements: the first statement whose SQL contains
   * {@code marker} waits until released. It is observed, never changed or answered.
   */
  static final class StatementBarrier {
    final CountDownLatch arrived = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    private final String marker;
    private final AtomicBoolean used = new AtomicBoolean();

    StatementBarrier(String marker) {
      this.marker = marker;
    }

    DataSource wrap(DataSource d) {
      return (DataSource)
          Proxy.newProxyInstance(
              DataSource.class.getClassLoader(),
              new Class<?>[] {DataSource.class},
              (proxy, m, args) -> {
                Object r = call(d, m, args);
                return r instanceof Connection c ? wrap(c) : r;
              });
    }

    private Connection wrap(Connection c) {
      return (Connection)
          Proxy.newProxyInstance(
              Connection.class.getClassLoader(),
              new Class<?>[] {Connection.class},
              (proxy, m, args) -> {
                if (m.getName().equals("prepareStatement")
                    && args != null
                    && args[0] instanceof String sql
                    && sql.contains(marker)
                    && used.compareAndSet(false, true)) {
                  arrived.countDown();
                  if (!release.await(60, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("barrier never released");
                  }
                }
                return call(c, m, args);
              });
    }

    private static Object call(Object target, Method m, Object[] args) throws Throwable {
      try {
        return m.invoke(target, args);
      } catch (InvocationTargetException e) {
        throw e.getCause();
      }
    }
  }

  private AuthenticatedRun authenticate(String run) {
    return new WorkloadAuthenticator(
            new TokenVerifier(w.issuer.profile(), w.issuer.trustRoot(), WorkloadIdentity.CLAIMS),
            new JdbcTemplate(w.t.h.world.dataSource(DbRole.BROKER)))
        .authenticate(w.token(run), Instant.now());
  }

  private static TaskStatuses statuses(DataSource broker) {
    return new TaskStatuses(new TaskAssignments(new JdbcTemplate(broker)), Clock.systemUTC());
  }

  private long providerRefundRequests(String order) {
    return w.t.h.world.p.providerLog().stream()
        .filter(
            e ->
                "REFUND".equals(e.get("resource_kind"))
                    && "POST".equals(e.get("method"))
                    && order.equals(e.get("resource_id")))
        .count();
  }

  /** A refund of an order IN the task, so only current authority can refuse it. */
  private HttpResponse<String> proposeOn(String run, String task, String key, String order)
      throws Exception {
    String body =
        SdkWorld.JSON.writeValueAsString(
            Map.of(
                "schema_version",
                "fuzegate.action-proposal.v1",
                "action",
                "refund.create",
                "request_id",
                "req-" + key,
                "idempotency_key",
                key,
                "task_ref",
                task,
                "arguments",
                Map.of(
                    "order_id",
                    order,
                    "amount",
                    Map.of("minor_units", 1_000, "currency", "USD"),
                    "reason_code",
                    "DAMAGED")));
    return w.rawPost(w.host.localUrl(), w.token(run), body);
  }

  /**
   * AT-TS-08: authenticated while valid; then the workload is revoked in the trusted registry while
   * the run stays ACTIVE. A status read made with that earlier authentication must not report
   * accepting, and the next public request is refused at authentication, as before.
   */
  @Test
  @Tag("AT-TS-08")
  void aRevokedWorkloadAfterAuthenticationNeverReportsAccepting() throws Exception {
    start("ts_workload_revoked", "run-ts-wl");
    AuthenticatedRun authenticated = authenticate("run-ts-wl");
    TaskStatuses statuses = statuses(w.t.h.world.dataSource(DbRole.BROKER));
    assertThat(statuses.assigned(authenticated).tasks())
        .extracting(TaskStatusView::acceptsActions)
        .containsExactly(true);
    w.t.h.world.owner(
        "update fuzegate.workloads set status = 'REVOKED', revoked_at = now()"
            + " where workload_id = ?",
        SdkWorld.WORKLOAD);
    assertThat(w.t.h.world.query("select status from fuzegate.runs where run_id = ?", "run-ts-wl"))
        .containsExactly(Map.of("status", "ACTIVE"));
    assertThat(statuses.assigned(authenticated).tasks())
        .as("a revoked workload is not current authority")
        .extracting(TaskStatusView::acceptsActions)
        .containsExactly(false);
    HttpResponse<String> refused = tasks("run-ts-wl");
    assertThat(refused.statusCode()).as(refused.body()).isEqualTo(401);
    assertThat(SdkWorld.map(refused.body())).containsEntry("error_code", "UNAUTHENTICATED");
  }

  /**
   * AT-TS-09: a LIVE tenant without any kill-lease row does not report accepting. TEST-ONLY
   * fixture: the lease fixture is stopped, and the owning role removes the row with its no-delete
   * guard disabled for that one transaction. After a renewal it accepts again (positive control).
   */
  @Test
  @Tag("AT-TS-09")
  @Tag("AT-KILL-02")
  void aLiveTenantWithoutAnyLeaseRowDoesNotAccept() throws Exception {
    start("ts_no_lease_row", "run-ts-nolease");
    assertThat(only(tasks("run-ts-nolease"))).containsEntry("accepts_actions", true);
    w.t.h.leasing(false);
    try (Connection c = w.t.h.world.connect(DbRole.MIGRATOR)) {
      c.setAutoCommit(false);
      B2World.exec(c, "alter table fuzegate.kill_leases disable trigger kill_leases_no_delete");
      B2World.exec(c, "delete from fuzegate.kill_leases where tenant_id = ?", B2World.TENANT);
      B2World.exec(c, "alter table fuzegate.kill_leases enable trigger kill_leases_no_delete");
      c.commit();
    }
    assertThat(
            w.t.h.world.single(
                "select count(*) from fuzegate.kill_leases where tenant_id = ?", B2World.TENANT))
        .isZero();
    assertThat(
            w.t.h.world.query(
                "select state from fuzegate.kill_switches where tenant_id = ?", B2World.TENANT))
        .containsExactly(Map.of("state", "LIVE"));
    assertThat(only(tasks("run-ts-nolease"))).containsEntry("accepts_actions", false);
    w.t.h.leasing(true);
    assertThat(only(tasks("run-ts-nolease"))).containsEntry("accepts_actions", true);
  }

  /**
   * AT-TS-10: a tenant kill committed BEFORE the status's authority observation is reported. The
   * read is held at its authority statement while the supervisor's coordinator commits the kill,
   * and it reports false. A following action is denied, and the provider receives no request.
   */
  @Test
  @Tag("AT-TS-10")
  @Tag("AT-KILL-01")
  void aKillCommittedBeforeTheAuthorityObservationIsReported() throws Exception {
    List<String> orders = new ArrayList<>();
    Observed o = observedAround("kill_lease_current", "ts_kill_before", "run-ts-before", orders);
    assertThat(o.accepts()).as("the kill committed before the observation").isFalse();
    HttpResponse<String> denied =
        proposeOn("run-ts-before", o.task(), "idem-ts-before", orders.get(0));
    assertThat(denied.statusCode()).as(denied.body()).isEqualTo(503);
    assertThat(providerRefundRequests(orders.get(0))).isZero();
    assertThat(w.t.h.world.providerRefunds(orders)).isEmpty();
  }

  /**
   * AT-TS-11: a tenant kill committed AFTER the authority observation but before the task reads
   * (the read is held at its bindings statement) is NOT seen by that report: it reports what it
   * observed, true. This is the documented limit of the advisory flag. The following action is
   * still denied, the provider receives no request, and a fresh status read reports false.
   */
  @Test
  @Tag("AT-TS-11")
  @Tag("AT-KILL-01")
  void aKillCommittedAfterTheAuthorityObservationIsNotSeenButStillDenies() throws Exception {
    List<String> orders = new ArrayList<>();
    Observed o =
        observedAround("from fuzegate.task_bindings", "ts_kill_after", "run-ts-after", orders);
    assertThat(o.accepts()).as("observed before the kill").isTrue();
    HttpResponse<String> denied =
        proposeOn("run-ts-after", o.task(), "idem-ts-after", orders.get(0));
    assertThat(denied.statusCode()).as(denied.body()).isEqualTo(503);
    assertThat(providerRefundRequests(orders.get(0))).isZero();
    assertThat(w.t.h.world.providerRefunds(orders)).isEmpty();
    assertThat(only(tasks("run-ts-after"))).containsEntry("accepts_actions", false);
  }

  private record Observed(String task, boolean accepts) {}

  /**
   * One status read is held at the statement containing {@code marker}. While it is held, the
   * supervisor's coordinator commits a tenant kill; then the read continues. Returns what it
   * reported.
   */
  private Observed observedAround(String marker, String name, String run, List<String> orders)
      throws Exception {
    w = new SdkWorld(name, SdkWorld.CONSOLE_ORIGIN, false);
    w.t.h.run(run);
    orders.addAll(w.t.orders(2, 10_000));
    TaskContract contract = w.t.task(orders, Duration.ofDays(2), false);
    w.t.h.bind(contract, run);
    AuthenticatedRun authenticated = authenticate(run);
    StatementBarrier barrier = new StatementBarrier(marker);
    TaskStatuses statuses = statuses(barrier.wrap(w.t.h.world.dataSource(DbRole.BROKER)));
    CompletableFuture<List<TaskStatusView>> read =
        CompletableFuture.supplyAsync(() -> statuses.assigned(authenticated).tasks());
    assertThat(barrier.arrived.await(60, TimeUnit.SECONDS))
        .as("the status read reached " + marker)
        .isTrue();
    w.r.rig.killAndVerify(
        new KillCoordinator.KillRequest(B2World.TENANT, Optional.empty(), "TS_OBSERVATION", false));
    assertThat(
            w.t.h.world.query(
                "select state from fuzegate.kill_switches where tenant_id = ?", B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED"));
    barrier.release.countDown();
    List<TaskStatusView> views = read.get(60, TimeUnit.SECONDS);
    assertThat(views).hasSize(1);
    assertThat(views.get(0).state().wire()).isEqualTo("ACTIVE");
    return new Observed(contract.taskId().value(), views.get(0).acceptsActions());
  }
}
