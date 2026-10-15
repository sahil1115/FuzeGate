package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.testing.DbRole;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Follow-up repair of kill containment scheduling and commit-outcome reporting (ADR-0024 record,
 * ADR-0016), AT-KCS-01..04. Real PostgreSQL; deterministic private fixtures instead of timing: a
 * recording actuator whose cut and stop fail independently, a worker pool that refuses work on
 * demand, and a supervisor data source that loses one commit answer and then refuses connections.
 * Each case was first run against the pre-repair code (red; evidence retained).
 */
@Tag("INV-10")
@Tag("GNG-07")
class ContainmentSchedulingIT {

  private DispatchHarness h;
  private ContainmentRig rig;

  @AfterEach
  void close() throws Exception {
    try {
      if (h != null) {
        h.world.p.db.administer("alter role fuzegate_supervisor login");
      }
    } finally {
      if (rig != null) {
        rig.close();
      }
      if (h != null) {
        h.close();
      }
    }
  }

  /** A worker pool that refuses every submission while {@code refuse} is set. */
  static final class RefusingWorkers extends AbstractExecutorService {
    final ExecutorService delegate = Executors.newFixedThreadPool(2);
    final AtomicInteger refused = new AtomicInteger();
    volatile boolean refuse;

    @Override
    public void execute(Runnable command) {
      if (refuse) {
        refused.incrementAndGet();
        throw new RejectedExecutionException("refused by the test");
      }
      delegate.execute(command);
    }

    @Override
    public void shutdown() {
      delegate.shutdown();
    }

    @Override
    public List<Runnable> shutdownNow() {
      return delegate.shutdownNow();
    }

    @Override
    public boolean isShutdown() {
      return delegate.isShutdown();
    }

    @Override
    public boolean isTerminated() {
      return delegate.isTerminated();
    }

    @Override
    public boolean awaitTermination(long timeout, TimeUnit unit) throws InterruptedException {
      return delegate.awaitTermination(timeout, unit);
    }
  }

  /**
   * The supervisor's data source with one lost commit answer: the first kill commit really commits
   * and then reports a lost connection; from then on, until {@code up}, every connection is refused
   * before anything is sent.
   */
  static final class LosingDataSource {
    final AtomicInteger refusedConnections = new AtomicInteger();
    volatile boolean lostOne;
    volatile boolean up;
    final DataSource proxy;

    LosingDataSource(DataSource real) {
      proxy =
          (DataSource)
              Proxy.newProxyInstance(
                  DataSource.class.getClassLoader(),
                  new Class<?>[] {DataSource.class},
                  (p, m, a) -> {
                    if (!"getConnection".equals(m.getName())) {
                      return call(real, m, a);
                    }
                    if (lostOne && !up) {
                      refusedConnections.incrementAndGet();
                      throw new SQLException("connection refused by the test", "08001");
                    }
                    Connection c = (Connection) call(real, m, a);
                    return Proxy.newProxyInstance(
                        Connection.class.getClassLoader(),
                        new Class<?>[] {Connection.class},
                        (cp, cm, ca) -> {
                          Object r = call(c, cm, ca);
                          if ("commit".equals(cm.getName()) && !lostOne) {
                            lostOne = true;
                            throw new SQLException("connection lost after commit", "08006");
                          }
                          return r;
                        });
                  });
    }

    private static Object call(Object target, Method m, Object[] a) throws Throwable {
      try {
        return m.invoke(target, a);
      } catch (InvocationTargetException e) {
        throw e.getCause();
      }
    }
  }

  private interface Check {
    boolean holds() throws Exception;
  }

  private static void await(Check check, Duration timeout, String what) throws Exception {
    long deadline = System.nanoTime() + timeout.toNanos();
    while (System.nanoTime() < deadline) {
      if (check.holds()) {
        return;
      }
      Thread.sleep(100);
    }
    throw new AssertionError("timed out waiting for " + what);
  }

  private static String text(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private JsonObject report(String killId) {
    return rig.coordinator.report(killId, false).orElseThrow();
  }

  private String step(String killId, String name) {
    return ((JsonObject) report(killId).get("steps").orElseThrow())
        .get(name)
        .map(v -> ((JsonString) v).value())
        .orElse("");
  }

  private long calls(String op) {
    return rig.actuator.calls.stream().filter(c -> c.startsWith(op + " ")).count();
  }

  private long events(String killId, String kind) throws Exception {
    return (Long)
        h.world.single(
            "select count(*) from fuzegate.containment_events where kill_id = ? and kind = ?",
            killId,
            kind);
  }

  private KillCoordinator.Engagement killTenant() {
    return rig.coordinator.engage(
        "op-kcs",
        new KillCoordinator.KillRequest(B2World.TENANT, Optional.empty(), "OPERATOR_HALT", false));
  }

  private void assertHaltedOnce(String killId) throws Exception {
    assertThat(
            h.world.query(
                "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED", "generation", 1L));
    assertThat(events(killId, "KILL_ENGAGED")).isEqualTo(1L);
  }

  /** Ticks the coordinator (as the lease keeper does) until {@code check} holds. */
  private void tickUntil(Check check, Duration timeout, String what) throws Exception {
    await(
        () -> {
          rig.coordinator.flushPending();
          Thread.sleep(400);
          return check.holds();
        },
        timeout,
        what);
  }

  /**
   * AT-KCS-01 (finding 1): the kill commits, the platform cut applies but the workload stop fails.
   * Later ticks retry the unfinished stop although the latch is already marked written; the cut,
   * which succeeded, is not sent again.
   */
  @Test
  @Tag("AT-KCS-01")
  @Tag("AT-KILL-08")
  void anUnfinishedPlatformStopIsRetriedAfterTheKillIsWritten() throws Exception {
    h = new DispatchHarness("kcs_stop_retry", true);
    rig = new ContainmentRig(h);
    h.leasing(true);
    rig.actuator.stopReachable = false;
    KillCoordinator.Engagement e = killTenant();
    assertThat(e.database()).isEqualTo("WRITTEN");
    rig.awaitVerified(e.killId());
    assertThat(rig.latch.withheldTenants()).isEmpty();
    assertThat(rig.actuator.running).as("the stop failed").isTrue();
    assertThat(step(e.killId(), "workload_stop")).startsWith("UNREACHABLE");
    assertThat(step(e.killId(), "egress_cut")).startsWith("APPLIED");

    rig.actuator.stopReachable = true;
    tickUntil(() -> !rig.actuator.running, Duration.ofSeconds(60), "the retried stop");
    assertThat(step(e.killId(), "workload_stop")).startsWith("APPLIED");
    assertThat(calls("cut")).as("the applied cut is not sent again").isEqualTo(1L);
    assertThat(calls("stop")).isGreaterThanOrEqualTo(2L);
    assertHaltedOnce(e.killId());
  }

  /**
   * AT-KCS-02 (finding 2): the database confirms the kill on a lease tick while no containment run
   * can be scheduled (the worker pool refuses). The deferred steps are not lost: a later tick
   * schedules them once the pool accepts work again. The refusal is reported.
   */
  @Test
  @Tag("AT-KCS-02")
  void deferredStepsAreNotLostWhenTheirSchedulingIsRefused() throws Exception {
    h = new DispatchHarness("kcs_refused", true);
    RefusingWorkers workers = new RefusingWorkers();
    rig = new ContainmentRig(h, h.world.dataSource(DbRole.SUPERVISOR), Optional.empty(), workers);
    h.leasing(true);
    String killId;
    try {
      h.world.p.db.administer("alter role fuzegate_supervisor nologin");
      h.world.p.db.administer(
          "select pg_terminate_backend(pid) from pg_stat_activity"
              + " where usename = 'fuzegate_supervisor'");
      KillCoordinator.Engagement e = killTenant();
      killId = e.killId();
      assertThat(e.database()).isEqualTo("PENDING");
      String id = killId;
      await(
          () -> "BLOCKED_KILL_NOT_WRITTEN".equals(step(id, "revocation")),
          Duration.ofSeconds(60),
          "the engage-time run to give up");
      Thread.sleep(1_000);
      workers.refuse = true;
    } finally {
      h.world.p.db.administer("alter role fuzegate_supervisor login");
    }
    // The tick confirms the write, but its run cannot be scheduled.
    rig.coordinator.flushPending();
    assertThat(text(report(killId), "database")).isEqualTo("WRITTEN");
    assertThat(workers.refused.get()).isGreaterThanOrEqualTo(1);
    assertThat(step(killId, "containment")).isEqualTo("WORKERS_UNAVAILABLE");
    workers.refuse = false;
    String id = killId;
    tickUntil(
        () -> events(id, "AUTHORITY_REVOKED") == 1L,
        Duration.ofSeconds(30),
        "the deferred revocation after the pool accepts work again");
    rig.awaitVerified(killId);
    assertHaltedOnce(killId);
  }

  /**
   * AT-KCS-03 (finding 3): the first kill commit's answer is lost (it did commit); the next attempt
   * fails before its own commit. The kill stays UNCERTAIN, never "nothing recorded", until the
   * idempotent write with the same kill id confirms it: one engagement, one generation.
   */
  @Test
  @Tag("AT-KCS-03")
  void anUncertainCommitStaysUncertainUntilAnIdempotentWriteResolvesIt() throws Exception {
    h = new DispatchHarness("kcs_uncertain", true);
    LosingDataSource data = new LosingDataSource(h.world.dataSource(DbRole.SUPERVISOR));
    rig = new ContainmentRig(h, data.proxy);
    h.leasing(true);
    KillCoordinator.Engagement e = killTenant();
    assertThat(e.database()).isEqualTo("UNCERTAIN");
    await(
        () -> data.refusedConnections.get() >= 2,
        Duration.ofSeconds(30),
        "later attempts failing before their commit");
    assertThat(text(report(e.killId()), "database"))
        .as("a later failure before commit cannot downgrade the uncertainty")
        .isEqualTo("UNCERTAIN");
    assertThat(rig.latch.withheldTenants()).contains(B2World.TENANT);
    data.up = true;
    tickUntil(
        () -> "WRITTEN".equals(text(report(e.killId()), "database")),
        Duration.ofSeconds(60),
        "the idempotent write to resolve the uncertainty");
    assertThat(text(report(e.killId()), "outcome")).isEqualTo("ALREADY_RECORDED");
    assertThat(rig.latch.withheldTenants()).isEmpty();
    rig.awaitVerified(e.killId());
    assertHaltedOnce(e.killId());
    assertThat(events(e.killId(), "AUTHORITY_REVOKED")).isEqualTo(1L);
  }

  /**
   * AT-KCS-04: a platform that never answers. Platform attempts are bounded (20 for cut and for
   * stop, with backoff), then reported exhausted; further ticks send nothing more, and the report
   * never claims the workload quiet.
   */
  @Test
  @Tag("AT-KCS-04")
  @Tag("AT-KILL-08")
  void unreachablePlatformAttemptsAreBoundedAndReportedExhausted() throws Exception {
    h = new DispatchHarness("kcs_exhausted", true);
    rig = new ContainmentRig(h);
    h.leasing(true);
    rig.actuator.reachable = false;
    KillCoordinator.Engagement e = killTenant();
    assertThat(e.database()).isEqualTo("WRITTEN");
    rig.awaitVerified(e.killId());
    tickUntil(
        () -> "ATTEMPTS_EXHAUSTED".equals(step(e.killId(), "platform")),
        Duration.ofMinutes(2),
        "the platform attempts to be exhausted");
    long cuts = calls("cut");
    long stops = calls("stop");
    assertThat(cuts).isEqualTo(20L);
    assertThat(stops).isEqualTo(20L);
    for (int i = 0; i < 5; i++) {
      rig.coordinator.flushPending();
      Thread.sleep(400);
    }
    assertThat(calls("cut")).as("no attempt after exhaustion").isEqualTo(cuts);
    assertThat(calls("stop")).isEqualTo(stops);
    JsonObject q = (JsonObject) report(e.killId()).get("quiescence").orElseThrow();
    assertThat(text(q, "verdict")).as("nothing claimed for the platform").isEqualTo("PARTIAL");
    assertHaltedOnce(e.killId());
  }
}
