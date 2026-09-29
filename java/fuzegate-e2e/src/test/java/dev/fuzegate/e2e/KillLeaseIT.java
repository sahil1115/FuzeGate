package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.supervisor.kill.KillStore;
import dev.fuzegate.supervisor.kill.LeaseKeeper;
import dev.fuzegate.supervisor.kill.Operators;
import dev.fuzegate.testing.DbRole;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 11 fail-closed behaviour when the kill path cannot write (real PostgreSQL): executors
 * require a current supervisor lease on the tenant's kill generation, so a supervisor that cannot
 * renew (its database path is gone, or it holds a kill it could not write) stops every dispatch
 * once the lease runs out, while its runtime and network actuators still act; the latched kill is
 * written when the database answers again. When ordinary connection slots are exhausted, the
 * supervisor still connects through the slots PostgreSQL reserves for it.
 */
@Tag("INV-10")
@Tag("GNG-07")
class KillLeaseIT {

  private DispatchHarness h;
  private ContainmentRig rig;

  @AfterEach
  void close() throws Exception {
    if (rig != null) {
      rig.close();
    }
    if (h != null) {
      h.close();
    }
  }

  private static DispatchRefusal refusal(DispatchResult r) {
    return r instanceof DispatchResult.Refused refused ? refused.reason() : null;
  }

  private void lease(int ttlSeconds) throws SQLException {
    try (Connection c = h.world.connect(DbRole.SUPERVISOR)) {
      B2World.exec(
          c,
          "select fuzegate.renew_kill_leases('test-lease-fixture', ?, array[]::text[])",
          ttlSeconds);
    }
  }

  /**
   * AT-KILL-02: an expired lease denies (KILL_LEASE_EXPIRED) before anything reaches the provider,
   * at the executor's own check and at the fence; it is transient (the outbox entry is not parked)
   * and a renewed lease lets the same intent dispatch once.
   */
  @Test
  @Tag("AT-KILL-02")
  @Tag("FS-06")
  void anExpiredLeaseDeniesDispatchUntilItIsRenewed() throws Exception {
    h = new DispatchHarness("p11_lease", true);
    List<String> orders = h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed c = h.committed(task, orders.get(0), 1_000, true);
    h.leasing(false);
    lease(5);
    Thread.sleep(6_000);
    long accesses = h.accesses(orders.get(0));
    assertThat(refusal(h.dispatcher().dispatch(c.order())))
        .isEqualTo(DispatchRefusal.KILL_LEASE_EXPIRED);
    assertThat(h.accesses(orders.get(0))).isEqualTo(accesses);
    // Transient: the entry was given back, not parked for abandonment.
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.dispatch_outbox where intent_id = ?"
                    + " and status = 'PENDING' and available_at < 'infinity'"
                    + " and last_reason = 'KILL_LEASE_EXPIRED'",
                c.order().intent().id().value()))
        .isEqualTo(1L);
    // The fence itself refuses without a current lease.
    DispatchHarness.SqlClaim claim = h.sqlClaim(c.order().intent().id().value(), "w-lease");
    assertThat(h.sqlFence(c.ready(), claim)).isEqualTo("KILL_LEASE_EXPIRED");
    h.expireLease(c.order().intent().id().value());
    h.leasing(true);
    DispatchResult r = h.dispatcher().dispatch(c.order());
    assertThat(((DispatchResult.Dispatched) r).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(h.refunds(orders.get(0))).hasSize(1);
  }

  /**
   * AT-KILL-02, AT-KILL-08 (partial failure reported): the supervisor loses its database path (the
   * server refuses its role's logins and its sessions end). A kill engaged then is latched but not
   * written; its actuators still cut egress and stop the workload; its report is PARTIAL (the
   * database is unreachable), never a success. The supervisor renews no lease, so once the lease
   * runs out every dispatch is denied. When the database answers again, the lease tick writes the
   * latched kill (a new generation, HALTED), revokes and verifies.
   */
  @Test
  @Tag("AT-KILL-02")
  @Tag("AT-KILL-08")
  void aSupervisorWithoutItsDatabaseFailsClosedThroughLeasesAndStillContains() throws Exception {
    h = new DispatchHarness("p11_lease_outage", true);
    rig = new ContainmentRig(h);
    List<String> orders = h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed c = h.committed(task, orders.get(0), 1_000, true);
    h.leasing(false);
    Operators operators = new Operators(rig.store, Clock.systemUTC(), Duration.ofMinutes(5));
    LeaseKeeper keeper =
        new LeaseKeeper(
            rig.store,
            rig.latch,
            rig.coordinator,
            operators,
            "sup-p11",
            true,
            Duration.ofSeconds(5),
            Clock.systemUTC());
    keeper.run();
    assertThat(keeper.lastFailure()).isEqualTo("NONE");
    Map<String, Object> evidence = new LinkedHashMap<>();
    String killId;
    try {
      h.world.p.db.administer("alter role fuzegate_supervisor nologin");
      h.world.p.db.administer(
          "select pg_terminate_backend(pid) from pg_stat_activity"
              + " where usename = 'fuzegate_supervisor'");
      keeper.run();
      assertThat(keeper.lastFailure()).isNotEqualTo("NONE");
      KillCoordinator.Engagement e =
          rig.coordinator.engage(
              "op-p11",
              new KillCoordinator.KillRequest(
                  B2World.TENANT, Optional.empty(), "OPERATOR_HALT", false));
      killId = e.killId();
      assertThat(e.database()).isEqualTo("PENDING");
      assertThat(e.outcome()).isEqualTo("LATCHED_ONLY");
      assertThat(rig.latch.withheldTenants()).contains(B2World.TENANT);
      // The actuators act without the database.
      long deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
      while (rig.actuator.running && System.nanoTime() < deadline) {
        Thread.sleep(100);
      }
      assertThat(rig.actuator.calls)
          .anyMatch(x -> x.startsWith("cut"))
          .anyMatch(x -> x.startsWith("stop"));
      // The report says what is not known.
      JsonObject partial = rig.coordinator.report(killId, false).orElseThrow();
      assertThat(
              ((JsonString)
                      ((JsonObject) partial.get("quiescence").orElseThrow())
                          .get("verdict")
                          .orElseThrow())
                  .value())
          .isEqualTo("PARTIAL");
      assertThat(((JsonString) partial.get("database").orElseThrow()).value()).isEqualTo("PENDING");
      // No renewal: once the lease runs out, dispatch is denied although the database the
      // executor reads still says LIVE.
      Thread.sleep(6_000);
      keeper.run();
      assertThat(
              h.world.query(
                  "select state from fuzegate.kill_switches where tenant_id = ?", B2World.TENANT))
          .containsExactly(Map.of("state", "LIVE"));
      assertThat(refusal(h.dispatcher().dispatch(c.order())))
          .isEqualTo(DispatchRefusal.KILL_LEASE_EXPIRED);
      assertThat(h.refunds(orders.get(0))).isEmpty();
      evidence.put("during_outage", Map.of("database", "PENDING", "lease", "EXPIRED"));
    } finally {
      h.world.p.db.administer("alter role fuzegate_supervisor login");
    }
    // The database answers again: the tick writes the latched kill and containment completes.
    keeper.run();
    assertThat(keeper.lastFailure()).isEqualTo("NONE");
    assertThat(rig.latch.withheldTenants()).isEmpty();
    assertThat(
            h.world.query(
                "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED", "generation", 1L));
    JsonObject report = rig.awaitVerified(killId);
    assertThat(((JsonString) report.get("database").orElseThrow()).value()).isEqualTo("WRITTEN");
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.containment_events where kill_id = ?"
                    + " and kind = 'AUTHORITY_REVOKED'",
                killId))
        .isEqualTo(1L);
    assertThat(refusal(h.dispatcher().dispatch(c.order())))
        .isIn(DispatchRefusal.KILLED, DispatchRefusal.GRANT_NOT_CURRENT);
    assertThat(h.refunds(orders.get(0))).isEmpty();
    evidence.put("after_outage", Map.of("database", "WRITTEN", "state", "HALTED"));
    evidence.put("actuator_calls", List.copyOf(rig.actuator.calls));
    h.world.evidence("kill-lease-outage", evidence);
  }

  /**
   * AT-KILL-02, AT-KILL-08: the database is reachable, but the kill-switch row is held by a
   * transaction (a stalled fence, say), so the kill cannot be written within its lock timeout. The
   * supervisor keeps it latched and renews every other tenant's lease but not this one: dispatch is
   * denied once the lease runs out, although the database still says LIVE. When the row is free,
   * the tick writes the kill.
   */
  @Test
  @Tag("AT-KILL-02")
  @Tag("AT-KILL-08")
  void aKillThatCannotBeWrittenWithholdsTheTenantsLease() throws Exception {
    h = new DispatchHarness("p11_lease_withheld", true);
    rig = new ContainmentRig(h);
    List<String> orders = h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed c = h.committed(task, orders.get(0), 1_000, true);
    h.world.owner(
        "insert into fuzegate.kill_switches (tenant_id, generation, state, reason_code)"
            + " values ('tenant-globex', 0, 'LIVE', 'PROVISIONED')");
    h.leasing(false);
    lease(5);
    LeaseKeeper keeper =
        new LeaseKeeper(
            rig.store,
            rig.latch,
            rig.coordinator,
            new Operators(rig.store, Clock.systemUTC(), Duration.ofMinutes(5)),
            "sup-p11",
            true,
            Duration.ofSeconds(5),
            Clock.systemUTC());
    KillCoordinator.Engagement e;
    try (Connection holder = h.world.connect(DbRole.MIGRATOR)) {
      holder.setAutoCommit(false);
      B2World.exec(
          holder,
          "select 1 from fuzegate.kill_switches where tenant_id = ? for share",
          B2World.TENANT);
      e =
          rig.coordinator.engage(
              "op-p11",
              new KillCoordinator.KillRequest(
                  B2World.TENANT, Optional.empty(), "OPERATOR_HALT", false));
      assertThat(e.database()).isEqualTo("PENDING");
      keeper.run();
      Thread.sleep(6_000);
      keeper.run();
      // Still LIVE in the database, but no current lease for this tenant; the other tenant's
      // lease is renewed by the same tick.
      assertThat(
              h.world.query(
                  "select state from fuzegate.kill_switches where tenant_id = ?", B2World.TENANT))
          .containsExactly(Map.of("state", "LIVE"));
      assertThat(
              h.world.single(
                  "select count(*) from fuzegate.kill_leases where tenant_id = 'tenant-globex'"
                      + " and holder = 'sup-p11' and expires_at > clock_timestamp()"))
          .isEqualTo(1L);
      assertThat(refusal(h.dispatcher().dispatch(c.order())))
          .isEqualTo(DispatchRefusal.KILL_LEASE_EXPIRED);
      assertThat(h.refunds(orders.get(0))).isEmpty();
      holder.rollback();
    }
    keeper.run();
    assertThat(rig.latch.withheldTenants()).isEmpty();
    assertThat(
            h.world.query(
                "select state from fuzegate.kill_switches where tenant_id = ?", B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED"));
    rig.awaitVerified(e.killId());
  }

  /**
   * The kill path's reserved database capacity: with every ordinary connection slot taken, an
   * ordinary role cannot connect (53300) while the supervisor still can, and a kill is written
   * through it.
   */
  @Test
  @Tag("AT-KILL-03")
  @Tag("AT-KILL-08")
  @Tag("FS-10")
  void theSupervisorStillConnectsWhenOrdinarySlotsAreExhausted() throws Exception {
    h = new DispatchHarness("p11_reserved", true);
    rig = new ContainmentRig(h);
    List<Connection> held = new ArrayList<>();
    String ordinary = null;
    Map<String, Object> evidence = new LinkedHashMap<>();
    try {
      for (int i = 0; i < 200 && ordinary == null; i++) {
        try {
          held.add(h.world.connect(DbRole.BROKER));
        } catch (SQLException e) {
          ordinary = e.getSQLState();
        }
      }
      assertThat(ordinary).isEqualTo("53300");
      evidence.put("ordinary_connections_opened", held.size());
      long start = System.nanoTime();
      KillCoordinator.Engagement e =
          rig.coordinator.engage(
              "op-p11",
              new KillCoordinator.KillRequest(
                  B2World.TENANT, Optional.empty(), "OPERATOR_HALT", false));
      evidence.put("kill_write_ms", (System.nanoTime() - start) / 1_000_000);
      assertThat(e.database()).isEqualTo("WRITTEN");
      assertThat(e.generation()).contains(1L);
      KillStore.KillState state = rig.store.killState(B2World.TENANT).orElseThrow();
      assertThat(state.state()).isEqualTo("HALTED");
    } finally {
      for (Connection c : held) {
        c.close();
      }
    }
    h.world.evidence("kill-reserved-connections", evidence);
  }
}
