package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.supervisor.actuator.WorkloadActuator;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.supervisor.kill.LeaseKeeper;
import dev.fuzegate.supervisor.kill.OperatorKillIds;
import dev.fuzegate.supervisor.kill.Operators;
import dev.fuzegate.testing.DbRole;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * D-G3-03b replay paths in supervisor processes built from the production containment classes
 * ({@link ContainmentRig}) over real PostgreSQL: AT-K3-18 (recovery evidence unavailable while the
 * platform is unavailable too: real lease keeping and dispatch), AT-K3-21 (ordering of initial
 * registration, initial database resolution, a lease tick and worker scheduling, under
 * deterministic barriers), AT-K3-22 (a genuine new kill without its database still stops the
 * platform) and the negative controls AT-K3-23..25. Supervisor A contains and a human recovers;
 * supervisor B receives the replay.
 */
@Tag("INV-10")
@Tag("GNG-07")
class KillReplayCoordinatorIT {

  private static final String ISSUER = "https://operators.k3r.test";
  private final List<ContainmentRig> rigs = new ArrayList<>();
  private DispatchHarness h;

  @AfterEach
  void close() throws Exception {
    try {
      if (h != null) {
        SupervisorCell.recoveryEvidence(h, true);
        h.world.p.db.administer("alter role fuzegate_supervisor login");
      }
    } finally {
      rigs.forEach(ContainmentRig::close);
      if (h != null) {
        h.close();
      }
    }
  }

  private void harness(String name) throws Exception {
    h = new DispatchHarness(name, true);
    h.world.owner(
        "insert into fuzegate.operators (issuer, subject, tenant_id, operator_id, may_kill,"
            + " may_recover, status) values (?, 'bob-lead', ?, 'op-bob', false, true, 'ACTIVE')",
        ISSUER,
        B2World.TENANT);
  }

  private ContainmentRig rig() {
    ContainmentRig r = new ContainmentRig(h);
    rigs.add(r);
    return r;
  }

  private static String id(String jti, Optional<String> run) {
    return OperatorKillIds.derive(
        ISSUER, jti, "POST:/v1/admin/kills", "sha256:" + "b".repeat(64), B2World.TENANT, run);
  }

  private static KillCoordinator.KillRequest tenantKill() {
    return new KillCoordinator.KillRequest(
        B2World.TENANT, Optional.empty(), "OPERATOR_HALT", false);
  }

  /** Supervisor A engages and fully contains the kill; a human recovers the tenant. */
  private long containedAndRecovered(ContainmentRig a, String killId) throws Exception {
    KillCoordinator.Engagement e = a.coordinator.engageOperatorKill("op-k3", tenantKill(), killId);
    assertThat(e.outcome()).isEqualTo("ENGAGED");
    a.awaitVerified(killId);
    long generation = e.generation().orElseThrow();
    Map<String, Object> r =
        a.coordinator.recover(ISSUER, "bob-lead", B2World.TENANT, generation, "INCIDENT_CLOSED");
    assertThat(r.get("outcome")).as(r.toString()).isEqualTo("RECOVERED");
    return (Long)
        h.world.single(
            "select max(seq) from fuzegate.containment_events where tenant_id = ?"
                + " and kind = 'KILL_RECOVERED'",
            B2World.TENANT);
  }

  private long events(String killId, long afterSeq) throws Exception {
    return (Long)
        h.world.single(
            "select count(*) from fuzegate.containment_events where kill_id = ? and seq > ?",
            killId,
            afterSeq);
  }

  private List<Map<String, Object>> killState() throws Exception {
    return h.world.query(
        "select state, generation from fuzegate.kill_switches where tenant_id = ?", B2World.TENANT);
  }

  private boolean leaseCurrent(long generation) throws Exception {
    return h.world.single(
            "select count(*) where fuzegate.kill_lease_current(?, ?)", B2World.TENANT, generation)
        == 1L;
  }

  private static JsonObject report(ContainmentRig rig, String killId) {
    return rig.coordinator.report(killId, false).orElseThrow();
  }

  private static String text(JsonObject o, String name) {
    return o.get(name).map(v -> ((JsonString) v).value()).orElse("");
  }

  private static String step(ContainmentRig rig, String killId, String name) {
    return text((JsonObject) report(rig, killId).get("steps").orElseThrow(), name);
  }

  private static long calls(ContainmentRig rig, String op) {
    return rig.actuator.calls.stream().filter(c -> c.startsWith(op + " ")).count();
  }

  private static DispatchRefusal refusal(DispatchResult r) {
    return r instanceof DispatchResult.Refused refused ? refused.reason() : null;
  }

  private LeaseKeeper keeper(ContainmentRig rig, String holder) {
    return new LeaseKeeper(
        rig.store,
        rig.latch,
        rig.coordinator,
        new Operators(rig.store, Clock.systemUTC(), Duration.ofMinutes(5)),
        holder,
        true,
        Duration.ofSeconds(5),
        Clock.systemUTC());
  }

  // ------------------------------------------------------------------------------------------
  // 2. Unavailable recovery evidence, platform unavailable too
  // ------------------------------------------------------------------------------------------

  /**
   * AT-K3-18: a recorded tenant kill, contained by A and then recovered by a human, is replayed at
   * B. The write answers ALREADY_RECORDED, but only B's recovery-evidence read fails, and B's
   * platform is unavailable. B keeps denial through the lease (its latch stays pending, the lease
   * lapses, a refund committed after the recovery is refused and nothing reaches the provider),
   * keeps attempting the platform stop, keeps the confirmed write WRITTEN and holds the one-shot
   * steps. Once the evidence is readable, B's next tick settles the latch, the lease is renewed and
   * the refund dispatches once; egress is never restored automatically.
   */
  @Test
  @Tag("AT-K3-18")
  void unavailableRecoveryEvidenceKeepsTheLeaseWithheldAndHoldsOneShotSteps() throws Exception {
    harness("k3_evidence_down");
    ContainmentRig a = rig();
    String killId = id("jti-k3-18-000000000000000", Optional.empty());
    long recoverySeq = containedAndRecovered(a, killId);
    h.leasing(true);
    List<String> orders = h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    h.killGeneration = 2;
    DispatchHarness.Committed c = h.committed(task, orders.get(0), 1_000, true);
    h.leasing(false);

    ContainmentRig b = rig();
    b.actuator.reachable = false;
    LeaseKeeper keeper = keeper(b, "sup-k3-b");
    keeper.run();
    assertThat(leaseCurrent(2)).as("B renews the recovered tenant's lease").isTrue();
    SupervisorCell.recoveryEvidence(h, false);
    assertThat(b.store.recoveredAfter(killId)).as("only the evidence read fails").isEmpty();
    assertThat(b.store.killState(B2World.TENANT)).isPresent();

    KillCoordinator.Engagement e = b.coordinator.engageOperatorKill("op-k3", tenantKill(), killId);
    assertThat(e.outcome()).isEqualTo("ALREADY_RECORDED");
    assertThat(e.database()).as("the confirmed write is never relabeled").isEqualTo("WRITTEN");
    keeper.run();
    Thread.sleep(6_000);
    keeper.run();
    assertThat(leaseCurrent(2)).as("denial kept: B withholds the lease").isFalse();
    assertThat(b.latch.withheldTenants()).containsExactly(B2World.TENANT);
    assertThat(refusal(h.dispatcher().dispatch(c.order())))
        .isEqualTo(DispatchRefusal.KILL_LEASE_EXPIRED);
    assertThat(h.refunds(orders.get(0))).isEmpty();
    assertThat(calls(b, "cut")).as("the platform stop is attempted").isPositive();
    assertThat(calls(b, "stop")).isPositive();
    assertThat(step(b, killId, "replay_evidence")).isEqualTo("UNAVAILABLE");
    assertThat(text(report(b, killId), "database")).isEqualTo("WRITTEN");
    assertThat(text(report(b, killId), "deferred")).isEqualTo("HELD_REPLAY_EVIDENCE_UNAVAILABLE");
    assertThat(events(killId, recoverySeq)).as("no one-shot step while unresolved").isZero();
    assertThat(killState()).containsExactly(Map.of("state", "LIVE", "generation", 2L));

    SupervisorCell.recoveryEvidence(h, true);
    keeper.run();
    assertThat(b.latch.withheldTenants()).isEmpty();
    assertThat(b.latch.get(killId).orElseThrow().written()).isTrue();
    assertThat(text(report(b, killId), "deferred")).isEqualTo("NOT_APPLICABLE_RECOVERED_REPLAY");
    assertThat(leaseCurrent(2)).isTrue();
    long platformCalls = b.actuator.calls.size();
    keeper.run();
    assertThat(b.actuator.calls)
        .as("no further platform step once resolved")
        .hasSize((int) platformCalls);
    assertThat(b.actuator.calls).noneMatch(call -> call.startsWith("restore "));
    assertThat(events(killId, recoverySeq)).isZero();
    assertThat(refusal(h.dispatcher().dispatch(c.order()))).isNull();
    assertThat(h.refunds(orders.get(0))).hasSize(1);
  }

  // ------------------------------------------------------------------------------------------
  // 4. Initial registration, initial database resolution, lease tick and worker scheduling
  // ------------------------------------------------------------------------------------------

  /**
   * TEST-ONLY barrier around the recovery-evidence read: while armed, every statement that reads a
   * recovery event waits until released, recording which thread arrived.
   */
  static final class EvidenceBarrier {
    final List<String> arrivals = new CopyOnWriteArrayList<>();
    final CountDownLatch release = new CountDownLatch(1);
    volatile boolean armed;

    DataSource wrap(DataSource d) {
      return (DataSource)
          Proxy.newProxyInstance(
              DataSource.class.getClassLoader(),
              new Class<?>[] {DataSource.class},
              (proxy, m, args) -> {
                Object r = call(d, m, args);
                return r instanceof Connection connection ? wrap(connection) : r;
              });
    }

    private Connection wrap(Connection c) {
      return (Connection)
          Proxy.newProxyInstance(
              Connection.class.getClassLoader(),
              new Class<?>[] {Connection.class},
              (proxy, m, args) -> {
                if (armed
                    && m.getName().equals("prepareStatement")
                    && args != null
                    && args[0] instanceof String sql
                    && sql.contains("KILL_RECOVERED")) {
                  arrivals.add(Thread.currentThread().getName());
                  if (!release.await(60, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("barrier never released");
                  }
                }
                return call(c, m, args);
              });
    }

    private static Object call(Object target, java.lang.reflect.Method m, Object[] args)
        throws Throwable {
      try {
        return m.invoke(target, args);
      } catch (InvocationTargetException e) {
        throw e.getCause();
      }
    }
  }

  /**
   * AT-K3-21: B's operator replay of a recovered kill is held at its recovery-evidence read, AFTER
   * registration and the confirmed write (ALREADY_RECORDED). While that initial processing is
   * unfinished, a duplicate request and a lease tick both observe the newly registered kill.
   * Neither may cause a platform step or schedule a worker before the recovery check: when the
   * barrier has been reached twice, no platform call and no worker submission may have happened.
   * Released, the evidence shows the recovery: no containment ever, the latch settled.
   */
  @Test
  @Tag("AT-K3-21")
  void aTickDuringInitialResolutionCausesNoPlatformEffectBeforeTheRecoveryCheck() throws Exception {
    harness("k3_ordering");
    String killId = id("jti-k3-21-000000000000000", Optional.empty());
    long recoverySeq = containedAndRecovered(rig(), killId);
    EvidenceBarrier barrier = new EvidenceBarrier();
    AtomicInteger submitted = new AtomicInteger();
    ThreadPoolExecutor workers =
        new ThreadPoolExecutor(2, 2, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>()) {
          @Override
          public void execute(Runnable command) {
            submitted.incrementAndGet();
            super.execute(command);
          }
        };
    ContainmentRig b =
        new ContainmentRig(
            h, barrier.wrap(h.world.dataSource(DbRole.SUPERVISOR)), Optional.empty(), workers);
    rigs.add(b);
    barrier.armed = true;

    CompletableFuture<KillCoordinator.Engagement> first =
        CompletableFuture.supplyAsync(
            () -> b.coordinator.engageOperatorKill("op-k3", tenantKill(), killId));
    await(() -> barrier.arrivals.size() >= 1, "the replay to reach its evidence read");
    assertThat(b.coordinator.known()).containsEntry(killId, "WRITTEN");

    KillCoordinator.Engagement duplicate =
        b.coordinator.engageOperatorKill("op-k3", tenantKill(), killId);
    assertThat(duplicate.deduplicated()).isTrue();
    CompletableFuture<Void> tick = CompletableFuture.runAsync(b.coordinator::flushPending);
    await(() -> barrier.arrivals.size() >= 2, "a second arrival at the evidence read");
    assertThat(b.actuator.calls).as("no platform step before the recovery check").isEmpty();
    assertThat(submitted.get()).as("no worker before the recovery check").isZero();

    barrier.release.countDown();
    KillCoordinator.Engagement e = first.get(30, TimeUnit.SECONDS);
    tick.get(30, TimeUnit.SECONDS);
    assertThat(e.outcome()).isEqualTo("ALREADY_RECORDED");
    assertThat(e.containment()).isEqualTo("NOT_APPLICABLE_RECOVERED_REPLAY");
    b.coordinator.flushPending();
    assertThat(b.actuator.calls).isEmpty();
    assertThat(submitted.get()).isZero();
    assertThat(b.latch.get(killId).orElseThrow().written()).isTrue();
    assertThat(b.latch.withheldTenants()).isEmpty();
    assertThat(events(killId, recoverySeq)).isZero();
    assertThat(killState()).containsExactly(Map.of("state", "LIVE", "generation", 2L));
  }

  /**
   * AT-K3-22: the opposite requirement. A genuine new operator kill while the supervisor has no
   * database still stops the platform (engage path and lease tick), with its latch pending; once
   * the database returns it is written and contained once.
   */
  @Test
  @Tag("AT-K3-22")
  void aNewKillWithoutItsDatabaseStillStopsThePlatform() throws Exception {
    harness("k3_new_kill_outage");
    ContainmentRig b = rig();
    String killId = id("jti-k3-22-000000000000000", Optional.empty());
    KillCoordinator.Engagement e;
    try {
      h.world.p.db.administer("alter role fuzegate_supervisor nologin");
      h.world.p.db.administer(
          "select pg_terminate_backend(pid) from pg_stat_activity"
              + " where usename = 'fuzegate_supervisor'");
      e = b.coordinator.engageOperatorKill("op-k3", tenantKill(), killId);
      assertThat(e.database()).isEqualTo("PENDING");
      await(() -> calls(b, "cut") >= 1 && calls(b, "stop") >= 1, "the platform stop");
      b.coordinator.flushPending();
      assertThat(b.latch.withheldTenants()).containsExactly(B2World.TENANT);
    } finally {
      h.world.p.db.administer("alter role fuzegate_supervisor login");
    }
    b.coordinator.flushPending();
    b.awaitVerified(killId);
    assertThat(text(report(b, killId), "outcome")).isEqualTo("ENGAGED");
    assertThat(killState()).containsExactly(Map.of("state", "HALTED", "generation", 1L));
    assertThat(b.latch.withheldTenants()).isEmpty();
    assertThat(calls(b, "cut")).isEqualTo(1L);
    assertThat(calls(b, "stop")).isEqualTo(1L);
  }

  // ------------------------------------------------------------------------------------------
  // 5. Negative controls
  // ------------------------------------------------------------------------------------------

  /**
   * AT-K3-23: ALREADY_RECORDED without a recovery is not suppressed. A holds the kill engaged; B's
   * replay finds it recorded and NOT recovered, so B contains it fully (platform and the deferred
   * steps) on one worker run, and its latch is settled.
   */
  @Test
  @Tag("AT-K3-23")
  void alreadyRecordedWithoutARecoveryKeepsItsContainmentWork() throws Exception {
    harness("k3_not_recovered");
    ContainmentRig a = rig();
    String killId = id("jti-k3-23-000000000000000", Optional.empty());
    a.actuator.reachable = false; // A's own platform work stays unfinished
    assertThat(a.coordinator.engageOperatorKill("op-k3", tenantKill(), killId).outcome())
        .isEqualTo("ENGAGED");
    ContainmentRig b = rig();
    KillCoordinator.Engagement e = b.coordinator.engageOperatorKill("op-k3", tenantKill(), killId);
    assertThat(e.outcome()).isEqualTo("ALREADY_RECORDED");
    assertThat(e.containment()).isEqualTo("SCHEDULED");
    b.awaitVerified(killId);
    assertThat(step(b, killId, "replay_evidence")).isEqualTo("NOT_RECOVERED");
    assertThat(calls(b, "cut")).isEqualTo(1L);
    assertThat(calls(b, "stop")).isEqualTo(1L);
    assertThat(text(report(b, killId), "deferred")).isEqualTo("COMPLETED");
    assertThat(b.latch.get(killId).orElseThrow().written()).isTrue();
    assertThat(killState()).containsExactly(Map.of("state", "HALTED", "generation", 1L));
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.containment_events where kill_id = ? and kind in"
                    + " ('KILL_ENGAGED', 'KILL_ALREADY_HALTED')",
                killId))
        .isEqualTo(1L);
  }

  /**
   * AT-K3-24: a LIVE tenant never implies that a run was recovered. A run kill is recorded (the
   * tenant stays LIVE); its replay at B is contained for the run (platform and deferred steps) and
   * is never checked as a recovered tenant kill.
   */
  @Test
  @Tag("AT-K3-24")
  void aLiveTenantNeverImpliesThatARunWasRecovered() throws Exception {
    harness("k3_run_live_tenant");
    ContainmentRig a = rig();
    Optional<String> run = Optional.of(DispatchHarness.RUN);
    String killId = id("jti-k3-24-000000000000000", run);
    KillCoordinator.KillRequest request =
        new KillCoordinator.KillRequest(B2World.TENANT, run, "OPERATOR_HALT", false);
    assertThat(a.coordinator.engageOperatorKill("op-k3", request, killId).outcome())
        .isEqualTo("ENGAGED");
    a.awaitVerified(killId);
    assertThat(killState()).containsExactly(Map.of("state", "LIVE", "generation", 0L));
    ContainmentRig b = rig();
    KillCoordinator.Engagement e = b.coordinator.engageOperatorKill("op-k3", request, killId);
    assertThat(e.outcome()).isEqualTo("ALREADY_RECORDED");
    assertThat(e.containment()).isEqualTo("SCHEDULED");
    b.awaitVerified(killId);
    assertThat(step(b, killId, "replay_evidence")).as("never checked for a run").isEmpty();
    assertThat(b.actuator.calls)
        .contains(
            "cut " + new WorkloadActuator.Scope(B2World.TENANT, run),
            "stop " + new WorkloadActuator.Scope(B2World.TENANT, run));
    assertThat(text(report(b, killId), "deferred")).isEqualTo("COMPLETED");
    assertThat(b.latch.get(killId).orElseThrow().written()).isTrue();
    assertThat(
            h.world.query("select status from fuzegate.runs where run_id = ?", DispatchHarness.RUN))
        .containsExactly(Map.of("status", "REVOKED"));
  }

  /**
   * AT-K3-25: a separate, newer kill keeps its latch and work. After B suppressed a recovered
   * replay, a new operator kill of the same tenant at B is engaged and contained (its platform
   * work, still unfinished, keeps being scheduled by the tick), and the suppressed kill stays
   * suppressed with its latch settled.
   */
  @Test
  @Tag("AT-K3-25")
  void aNewerKillKeepsItsLatchAndWorkAfterARecoveredReplayIsSuppressed() throws Exception {
    harness("k3_newer_kill");
    String recovered = id("jti-k3-25-recovered-00000", Optional.empty());
    long recoverySeq = containedAndRecovered(rig(), recovered);
    ContainmentRig b = rig();
    KillCoordinator.Engagement replay =
        b.coordinator.engageOperatorKill("op-k3", tenantKill(), recovered);
    assertThat(replay.containment()).isEqualTo("NOT_APPLICABLE_RECOVERED_REPLAY");
    assertThat(b.actuator.calls).isEmpty();

    b.actuator.reachable = false; // the newer kill's platform work stays unfinished
    String newer = id("jti-k3-25-newer-000000000", Optional.empty());
    KillCoordinator.Engagement e = b.coordinator.engageOperatorKill("op-k3", tenantKill(), newer);
    assertThat(e.outcome()).isEqualTo("ENGAGED");
    assertThat(e.containment()).isEqualTo("SCHEDULED");
    assertThat(e.generation()).contains(3L);
    b.awaitVerified(newer);
    long attempts = calls(b, "cut");
    assertThat(attempts).isPositive();
    await(
        () -> {
          b.coordinator.flushPending(); // a lease tick
          return calls(b, "cut") > attempts;
        },
        "the newer kill's platform retry");
    b.coordinator.flushPending();
    assertThat(b.actuator.calls)
        .allMatch(call -> call.startsWith("cut ") || call.startsWith("stop "));
    assertThat(text(report(b, newer), "deferred")).isEqualTo("COMPLETED");
    assertThat(b.latch.get(newer).orElseThrow().written()).isTrue();
    assertThat(text(report(b, recovered), "deferred")).isEqualTo("NOT_APPLICABLE_RECOVERED_REPLAY");
    assertThat(b.latch.get(recovered).orElseThrow().written()).isTrue();
    assertThat(events(recovered, recoverySeq)).isZero();
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.containment_events where kill_id = ?"
                    + " and kind = 'AUTHORITY_REVOKED'",
                newer))
        .isEqualTo(1L);
    assertThat(killState()).containsExactly(Map.of("state", "HALTED", "generation", 3L));
  }

  private interface Check {
    boolean holds() throws Exception;
  }

  private static void await(Check check, String what) throws Exception {
    long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
    while (System.nanoTime() < deadline) {
      if (check.holds()) {
        return;
      }
      Thread.sleep(50);
    }
    throw new AssertionError("timed out waiting for " + what);
  }
}
