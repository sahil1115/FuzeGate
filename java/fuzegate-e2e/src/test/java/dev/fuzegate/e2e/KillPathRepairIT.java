package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.supervisor.kill.LeaseKeeper;
import dev.fuzegate.supervisor.kill.Operators;
import dev.fuzegate.testing.DbRole;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Repair N-1 (ADR-0024 record, ADR-0016): a failure to persist the supervisor's local latch never
 * stops an authorized kill from being written to the database or from cutting egress and stopping
 * the workload; the persistence failure is reported, never claimed durable, and a confirmed
 * database write is never relabeled pending by a later local failure (AT-KPR-01..04). Real
 * PostgreSQL; the latch file is a real file whose writes fail because its temporary path is
 * occupied by a directory (a failure root cannot bypass); the recording actuator is the platform
 * oracle. AT-KPR-02..04 were first run against the pre-repair code (red; evidence retained).
 */
@Tag("INV-10")
@Tag("GNG-07")
class KillPathRepairIT {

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

  /** Makes every latch-file write fail: its temporary path becomes a non-empty directory. */
  static void breakLatchStore(Path dir) throws IOException {
    Path blocked = dir.resolve("kill-latches.txt.tmp");
    Files.createDirectories(blocked);
    Files.writeString(blocked.resolve("blocker"), "x");
  }

  /** The latch file's line for a kill, if the file holds one. */
  static Optional<String> latchLine(Path dir, String killId) throws IOException {
    Path file = dir.resolve("kill-latches.txt");
    if (!Files.isRegularFile(file)) {
      return Optional.empty();
    }
    return Files.readAllLines(file, StandardCharsets.US_ASCII).stream()
        .filter(l -> l.startsWith(killId + " "))
        .findFirst();
  }

  private static String text(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private static DispatchRefusal refusal(DispatchResult r) {
    return r instanceof DispatchResult.Refused refused ? refused.reason() : null;
  }

  private static void await(BooleanSupplier condition, Duration timeout, String what)
      throws InterruptedException {
    long deadline = System.nanoTime() + timeout.toNanos();
    while (System.nanoTime() < deadline) {
      if (condition.getAsBoolean()) {
        return;
      }
      Thread.sleep(100);
    }
    throw new AssertionError("timed out waiting for " + what);
  }

  private void start(String name, Path latchDir) throws Exception {
    h = new DispatchHarness(name, true);
    rig = new ContainmentRig(h, h.world.dataSource(DbRole.SUPERVISOR), Optional.of(latchDir));
  }

  private KillCoordinator.Engagement killTenant() {
    return rig.coordinator.engage(
        "op-kpr",
        new KillCoordinator.KillRequest(B2World.TENANT, Optional.empty(), "OPERATOR_HALT", false));
  }

  private long events(String killId, String kind) throws Exception {
    return (Long)
        h.world.single(
            "select count(*) from fuzegate.containment_events where kill_id = ? and kind = ?",
            killId,
            kind);
  }

  private void supervisorDatabase(boolean available) throws Exception {
    if (available) {
      h.world.p.db.administer("alter role fuzegate_supervisor login");
    } else {
      h.world.p.db.administer("alter role fuzegate_supervisor nologin");
      h.world.p.db.administer(
          "select pg_terminate_backend(pid) from pg_stat_activity"
              + " where usename = 'fuzegate_supervisor'");
    }
  }

  private void assertHaltedOnce(String killId) throws Exception {
    assertThat(
            h.world.query(
                "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED", "generation", 1L));
    assertThat(events(killId, "KILL_ENGAGED")).isEqualTo(1L);
    assertThat(events(killId, "AUTHORITY_REVOKED")).isEqualTo(1L);
  }

  /** AT-KPR-01: the healthy control. Durable latch, written kill, platform stop, full sequence. */
  @Test
  @Tag("AT-KPR-01")
  @Tag("AT-KILL-01")
  void aHealthyAuthorizedKillIsDurablyLatchedWrittenAndContained(@TempDir Path dir)
      throws Exception {
    start("kpr_healthy", dir);
    h.leasing(true);
    List<String> orders = h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed c = h.committed(task, orders.get(0), 1_000, true);
    KillCoordinator.Engagement e = killTenant();
    assertThat(e.database()).isEqualTo("WRITTEN");
    assertThat(e.outcome()).isEqualTo("ENGAGED");
    JsonObject report = rig.awaitVerified(e.killId());
    assertThat(text(report, "database")).isEqualTo("WRITTEN");
    assertThat(text(report, "latch_persistence")).isEqualTo("DURABLE");
    assertThat(latchLine(dir, e.killId())).hasValueSatisfying(l -> assertThat(l).endsWith(" W"));
    assertThat(rig.actuator.calls).filteredOn(x -> x.startsWith("cut")).hasSize(1);
    assertThat(rig.actuator.calls).filteredOn(x -> x.startsWith("stop")).hasSize(1);
    assertHaltedOnce(e.killId());
    assertThat(refusal(h.dispatcher().dispatch(c.order())))
        .isIn(DispatchRefusal.KILLED, DispatchRefusal.GRANT_NOT_CURRENT);
    assertThat(h.refunds(orders.get(0))).isEmpty();
  }

  /**
   * AT-KPR-02 (N-1): the latch file cannot be written when the kill arrives. The kill is still
   * written and contained; its latch is reported FAILED and the file never claims it.
   */
  @Test
  @Tag("AT-KPR-02")
  void aLatchWriteFailureStillWritesAndContainsTheKillAndReportsTheFailure(@TempDir Path dir)
      throws Exception {
    start("kpr_latch_fail", dir);
    h.leasing(true);
    breakLatchStore(dir);
    KillCoordinator.Engagement e = killTenant();
    assertThat(e.database()).isEqualTo("WRITTEN");
    assertThat(e.outcome()).isEqualTo("ENGAGED");
    JsonObject report = rig.awaitVerified(e.killId());
    assertThat(text(report, "latch_persistence")).isEqualTo("FAILED");
    assertThat(latchLine(dir, e.killId())).as("no durability is claimed").isEmpty();
    assertThat(rig.actuator.calls)
        .anyMatch(x -> x.startsWith("cut"))
        .anyMatch(x -> x.startsWith("stop"));
    assertHaltedOnce(e.killId());
  }

  /**
   * AT-KPR-03 (N-1): the kill is durably latched but cannot be written; once its containment run
   * gave up, the latch file breaks and the database returns. The lease tick's confirmed write stays
   * WRITTEN (not relabeled PENDING by the failed latch update), and the remaining steps run.
   */
  @Test
  @Tag("AT-KPR-03")
  void aLatchUpdateFailureAfterAConfirmedWriteNeverRelabelsItPending(@TempDir Path dir)
      throws Exception {
    start("kpr_mark_fail", dir);
    h.leasing(false);
    KillCoordinator.Engagement e;
    try {
      supervisorDatabase(false);
      e = killTenant();
      assertThat(e.database()).isEqualTo("PENDING");
      assertThat(latchLine(dir, e.killId())).hasValueSatisfying(l -> assertThat(l).endsWith(" P"));
      String id = e.killId();
      // Wait until the engage-time containment run gave up on the database.
      await(
          () ->
              rig.coordinator
                  .report(id, false)
                  .map(
                      r ->
                          ((JsonObject) r.get("steps").orElseThrow())
                              .get("revocation")
                              .map(v -> ((JsonString) v).value().equals("BLOCKED_KILL_NOT_WRITTEN"))
                              .orElse(false))
                  .orElse(false),
          Duration.ofSeconds(60),
          "the engage-time containment run to stop retrying");
      breakLatchStore(dir);
    } finally {
      supervisorDatabase(true);
    }
    rig.coordinator.flushPending();
    JsonObject now = rig.coordinator.report(e.killId(), false).orElseThrow();
    assertThat(text(now, "database")).as("a confirmed write stays confirmed").isEqualTo("WRITTEN");
    JsonObject report = rig.awaitVerified(e.killId());
    assertThat(text(report, "database")).isEqualTo("WRITTEN");
    assertThat(text(report, "latch_persistence")).isEqualTo("FAILED");
    // The file still says pending: stale but safe (a restart only re-submits the same kill id).
    assertThat(latchLine(dir, e.killId())).hasValueSatisfying(l -> assertThat(l).endsWith(" P"));
    assertThat(rig.latch.withheldTenants()).isEmpty();
    assertHaltedOnce(e.killId());
  }

  /**
   * AT-KPR-04 (N-1): the latch file cannot be written AND the database is unavailable. The latch is
   * held in memory: the platform stops the workload, the tenant's lease is withheld so dispatch is
   * denied, and once the database returns the kill is written and the sequence completes.
   */
  @Test
  @Tag("AT-KPR-04")
  @Tag("AT-KILL-02")
  void withoutLatchFileOrDatabaseTheKillStillStopsLocallyAndWithholdsTheLease(@TempDir Path dir)
      throws Exception {
    start("kpr_both_fail", dir);
    List<String> orders = h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed c = h.committed(task, orders.get(0), 1_000, true);
    h.leasing(false);
    LeaseKeeper keeper =
        new LeaseKeeper(
            rig.store,
            rig.latch,
            rig.coordinator,
            new Operators(rig.store, Clock.systemUTC(), Duration.ofMinutes(5)),
            "sup-kpr",
            true,
            Duration.ofSeconds(5),
            Clock.systemUTC());
    keeper.run();
    assertThat(keeper.lastFailure()).isEqualTo("NONE");
    breakLatchStore(dir);
    String killId;
    try {
      supervisorDatabase(false);
      KillCoordinator.Engagement e = killTenant();
      killId = e.killId();
      assertThat(e.database()).isEqualTo("PENDING");
      assertThat(e.outcome()).isEqualTo("LATCHED_ONLY");
      assertThat(rig.latch.withheldTenants()).contains(B2World.TENANT);
      await(() -> !rig.actuator.running, Duration.ofSeconds(20), "the platform stop");
      assertThat(rig.actuator.calls).anyMatch(x -> x.startsWith("cut"));
      JsonObject partial = rig.coordinator.report(killId, false).orElseThrow();
      assertThat(text(partial, "latch_persistence")).isEqualTo("FAILED");
      assertThat(text(partial, "database")).isEqualTo("PENDING");
      Thread.sleep(6_000);
      keeper.run();
      assertThat(
              h.world.query(
                  "select state from fuzegate.kill_switches where tenant_id = ?", B2World.TENANT))
          .containsExactly(Map.of("state", "LIVE"));
      assertThat(refusal(h.dispatcher().dispatch(c.order())))
          .isEqualTo(DispatchRefusal.KILL_LEASE_EXPIRED);
      assertThat(h.refunds(orders.get(0))).isEmpty();
    } finally {
      supervisorDatabase(true);
    }
    keeper.run();
    assertThat(rig.latch.withheldTenants()).isEmpty();
    JsonObject report = rig.awaitVerified(killId);
    assertThat(text(report, "database")).isEqualTo("WRITTEN");
    assertThat(text(report, "latch_persistence")).isEqualTo("FAILED");
    assertThat(latchLine(dir, killId)).isEmpty();
    assertHaltedOnce(killId);
    assertThat(refusal(h.dispatcher().dispatch(c.order())))
        .isIn(DispatchRefusal.KILLED, DispatchRefusal.GRANT_NOT_CURRENT);
    assertThat(h.refunds(orders.get(0))).isEmpty();
  }
}
