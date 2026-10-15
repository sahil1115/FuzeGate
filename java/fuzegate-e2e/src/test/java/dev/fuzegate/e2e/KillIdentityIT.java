package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.supervisor.kill.KillLatch;
import dev.fuzegate.testing.DbRole;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * D-G3-03b: token-derived kill ids and atomic kill-id deduplication (ADR-0024 record, ADR-0016),
 * AT-K3-01..04 and AT-K3-12..15. Real PostgreSQL. Concurrency is FORCED, not timed: the test holds
 * the kill-switch (or run) row, waits until a lock observer sees both kill calls blocked in the
 * database at once, then releases them. Separate supervisor JVMs ({@link SupervisorCell}) with
 * synthetic-actuator logs as the platform oracle. Every case here was first run against the
 * pre-repair code (red; evidence retained).
 */
@Tag("INV-10")
@Tag("GNG-07")
class KillIdentityIT {

  private static final String GLOBEX = "tenant-globex";
  private static final SecureRandom RANDOM = new SecureRandom();
  private SupervisorCell cell;

  @AfterEach
  void close() throws Exception {
    if (cell != null) {
      cell.close();
    }
  }

  /** A fresh id of the derived format (never reused across tests). */
  private static String freshId() {
    String alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    StringBuilder s = new StringBuilder("kill-");
    for (int i = 0; i < 32; i++) {
      s.append(alphabet.charAt(RANDOM.nextInt(32)));
    }
    return s.toString();
  }

  private interface Call {
    String run() throws Exception;
  }

  private static CompletableFuture<String> async(Call call) {
    return CompletableFuture.supplyAsync(
        () -> {
          try {
            return call.run();
          } catch (Exception e) {
            return "REFUSED:" + (e instanceof SQLException s ? s.getSQLState() : e.toString());
          }
        });
  }

  private String engageTenant(String killId, String tenant) throws SQLException {
    try (Connection c = cell.h.world.connect(DbRole.SUPERVISOR);
        PreparedStatement s =
            c.prepareStatement(
                "select outcome from fuzegate.engage_tenant_kill(?, ?, 'op-k3', 'OPERATOR_HALT', ?)")) {
      s.setString(1, killId);
      s.setString(2, tenant);
      s.setObject(3, Instant.now().atOffset(ZoneOffset.UTC));
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getString(1);
      }
    }
  }

  private String engageRun(String killId, String tenant, String run) throws SQLException {
    try (Connection c = cell.h.world.connect(DbRole.SUPERVISOR);
        PreparedStatement s =
            c.prepareStatement(
                "select outcome from fuzegate.engage_run_kill(?, ?, ?, 'op-k3', 'OPERATOR_HALT',"
                    + " ?)")) {
      s.setString(1, killId);
      s.setString(2, tenant);
      s.setString(3, run);
      s.setObject(4, Instant.now().atOffset(ZoneOffset.UTC));
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getString(1);
      }
    }
  }

  private static String refused(Call call) {
    try {
      return call.run();
    } catch (Exception e) {
      return "REFUSED:" + (e instanceof SQLException s ? s.getSQLState() : e.toString());
    }
  }

  private long engagements(String killId) throws Exception {
    return (Long)
        cell.h.world.single(
            "select count(*) from fuzegate.containment_events where kill_id = ? and kind in"
                + " ('KILL_ENGAGED', 'KILL_ALREADY_HALTED', 'RUN_KILLED', 'RUN_ALREADY_STOPPED')",
            killId);
  }

  private long scopes(String killId) throws Exception {
    return (Long)
        cell.h.world.single(
            "select count(distinct (tenant_id, scope, scope_id)) from fuzegate.containment_events"
                + " where kill_id = ?",
            killId);
  }

  private long tenantEngagements(String tenant) throws Exception {
    return (Long)
        cell.h.world.single(
            "select count(*) from fuzegate.containment_events where tenant_id = ? and kind in"
                + " ('KILL_ENGAGED', 'KILL_ALREADY_HALTED')",
            tenant);
  }

  private List<Map<String, Object>> killState(String tenant) throws Exception {
    return cell.h.world.query(
        "select state, generation from fuzegate.kill_switches where tenant_id = ?", tenant);
  }

  /** Holds rows FOR SHARE, so kill calls block on them; returns the open transaction. */
  private Connection hold(String sql, String... ids) throws SQLException {
    Connection owner = cell.h.world.connect(DbRole.MIGRATOR);
    owner.setAutoCommit(false);
    for (String id : ids) {
      try (PreparedStatement s = owner.prepareStatement(sql)) {
        s.setString(1, id);
        s.execute();
      }
    }
    return owner;
  }

  private boolean bothBlocked(String like) throws Exception {
    long deadline = System.nanoTime() + Duration.ofMillis(2_500).toNanos();
    while (System.nanoTime() < deadline) {
      if (cell.lockWaiters("fuzegate_supervisor", like) >= 2) {
        return true;
      }
      Thread.sleep(20);
    }
    return false;
  }

  private void globex() throws Exception {
    cell.h.world.owner(
        "insert into fuzegate.kill_switches (tenant_id, generation, state, reason_code)"
            + " values (?, 0, 'LIVE', 'PROVISIONED')",
        GLOBEX);
  }

  // ------------------------------------------------------------------------------------------
  // Database-level atomic deduplication and scope binding (forced overlap)
  // ------------------------------------------------------------------------------------------

  /** AT-K3-12: two overlapping tenant kills with the SAME id: one engagement, one generation. */
  @Test
  @Tag("AT-K3-12")
  void overlappingSameIdTenantKillsEngageOnce(@TempDir Path dir) throws Exception {
    cell = new SupervisorCell("k3_tenant_race", dir);
    String id = freshId();
    List<CompletableFuture<String>> calls = new ArrayList<>();
    boolean overlapped;
    try (Connection owner =
        hold(
            "select 1 from fuzegate.kill_switches where tenant_id = ? for share", B2World.TENANT)) {
      calls.add(async(() -> engageTenant(id, B2World.TENANT)));
      calls.add(async(() -> engageTenant(id, B2World.TENANT)));
      overlapped = bothBlocked("%engage_tenant_kill%");
      owner.rollback();
    }
    List<String> outcomes = new ArrayList<>();
    for (CompletableFuture<String> f : calls) {
      outcomes.add(f.get(30, TimeUnit.SECONDS));
    }
    assertThat(overlapped).as("both kill calls blocked in the database together").isTrue();
    assertThat(outcomes).containsExactlyInAnyOrder("ENGAGED", "ALREADY_RECORDED");
    assertThat(engagements(id)).as("one engagement event").isEqualTo(1L);
    assertThat(killState(B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED", "generation", 1L));
  }

  /** AT-K3-13: two overlapping run kills with the SAME id: one engagement event. */
  @Test
  @Tag("AT-K3-13")
  void overlappingSameIdRunKillsEngageOnce(@TempDir Path dir) throws Exception {
    cell = new SupervisorCell("k3_run_race", dir);
    String id = freshId();
    List<CompletableFuture<String>> calls = new ArrayList<>();
    boolean overlapped;
    try (Connection owner =
        hold("select 1 from fuzegate.runs where run_id = ? for share", DispatchHarness.RUN)) {
      calls.add(async(() -> engageRun(id, B2World.TENANT, DispatchHarness.RUN)));
      calls.add(async(() -> engageRun(id, B2World.TENANT, DispatchHarness.RUN)));
      overlapped = bothBlocked("%engage_run_kill%");
      owner.rollback();
    }
    List<String> outcomes = new ArrayList<>();
    for (CompletableFuture<String> f : calls) {
      outcomes.add(f.get(30, TimeUnit.SECONDS));
    }
    assertThat(overlapped).as("both kill calls blocked in the database together").isTrue();
    assertThat(outcomes).containsExactlyInAnyOrder("ENGAGED", "ALREADY_RECORDED");
    assertThat(engagements(id)).as("one engagement event").isEqualTo(1L);
    assertThat(
            cell.h.world.query(
                "select status from fuzegate.runs where run_id = ?", DispatchHarness.RUN))
        .containsExactly(Map.of("status", "REVOKED"));
  }

  /**
   * AT-K3-14: a kill id names one scope. The same id for another tenant, a tenant id reused for a
   * run kill and a run id reused for another tenant's kill are refused, never merged.
   */
  @Test
  @Tag("AT-K3-14")
  void aKillIdIsBoundToOneScopeAcrossTenantAndRunKills(@TempDir Path dir) throws Exception {
    cell = new SupervisorCell("k3_scope", dir);
    globex();
    String tenantId = freshId();
    assertThat(engageTenant(tenantId, B2World.TENANT)).isEqualTo("ENGAGED");
    assertThat(refused(() -> engageTenant(tenantId, GLOBEX))).startsWith("REFUSED");
    assertThat(refused(() -> engageRun(tenantId, B2World.TENANT, DispatchHarness.RUN)))
        .as("a tenant kill id reused for a run kill")
        .startsWith("REFUSED");
    String runId = freshId();
    assertThat(engageRun(runId, B2World.TENANT, DispatchHarness.RUN)).isEqualTo("ENGAGED");
    assertThat(refused(() -> engageTenant(runId, GLOBEX)))
        .as("a run kill id reused for another tenant's kill")
        .startsWith("REFUSED");
    for (String id : List.of(tenantId, runId)) {
      assertThat(scopes(id)).as("one scope for " + id).isEqualTo(1L);
      assertThat(engagements(id)).isEqualTo(1L);
    }
    assertThat(killState(GLOBEX)).containsExactly(Map.of("state", "LIVE", "generation", 0L));
  }

  /** AT-K3-15: the same id for two tenants, overlapping: one engages, the other is refused. */
  @Test
  @Tag("AT-K3-15")
  void overlappingSameIdKillsForTwoTenantsAreNeverMerged(@TempDir Path dir) throws Exception {
    cell = new SupervisorCell("k3_cross_race", dir);
    globex();
    String id = freshId();
    List<CompletableFuture<String>> calls = new ArrayList<>();
    boolean overlapped;
    try (Connection owner =
        hold(
            "select 1 from fuzegate.kill_switches where tenant_id = ? for share",
            B2World.TENANT,
            GLOBEX)) {
      calls.add(async(() -> engageTenant(id, B2World.TENANT)));
      calls.add(async(() -> engageTenant(id, GLOBEX)));
      overlapped = bothBlocked("%engage_tenant_kill%");
      owner.rollback();
    }
    List<String> outcomes = new ArrayList<>();
    for (CompletableFuture<String> f : calls) {
      outcomes.add(f.get(30, TimeUnit.SECONDS));
    }
    assertThat(overlapped).as("both kill calls blocked in the database together").isTrue();
    assertThat(outcomes).filteredOn("ENGAGED"::equals).hasSize(1);
    assertThat(outcomes).filteredOn(o -> o.startsWith("REFUSED")).hasSize(1);
    assertThat(scopes(id)).as("never merged").isEqualTo(1L);
    assertThat(engagements(id)).isEqualTo(1L);
  }

  // ------------------------------------------------------------------------------------------
  // Local latch
  // ------------------------------------------------------------------------------------------

  /**
   * AT-K3-04: latching an existing id never resets a written latch, nor duplicates a pending one.
   */
  @Test
  @Tag("AT-K3-04")
  void latchingAnExistingIdIsANoOp() {
    KillLatch latch = new KillLatch(Optional.empty());
    String written = freshId();
    KillLatch.Latch w =
        new KillLatch.Latch(
            written,
            B2World.TENANT,
            Optional.empty(),
            "OPERATOR_HALT",
            "op-k3",
            Instant.now(),
            false);
    latch.latch(w);
    latch.written(written);
    latch.latch(w);
    assertThat(latch.get(written).orElseThrow().written()).as("stays written").isTrue();
    assertThat(latch.withheldTenants()).isEmpty();
    String pending = freshId();
    KillLatch.Latch p =
        new KillLatch.Latch(
            pending, GLOBEX, Optional.empty(), "OPERATOR_HALT", "op-k3", Instant.now(), false);
    latch.latch(p);
    latch.latch(p);
    assertThat(latch.pending()).extracting(KillLatch.Latch::killId).containsExactly(pending);
    assertThat(latch.withheldTenants()).containsExactly(GLOBEX);
  }

  // ------------------------------------------------------------------------------------------
  // Through the admin path, separate supervisor JVMs
  // ------------------------------------------------------------------------------------------

  /**
   * AT-K3-01: the SAME operator token sent concurrently to two supervisor JVMs (each accepts it
   * once; single use is per process) names the same kill: one engagement, one generation.
   */
  @Test
  @Tag("AT-K3-01")
  void oneTokenAtTwoSupervisorsIsOneKill(@TempDir Path dir) throws Exception {
    cell = new SupervisorCell("k3_two_jvms", dir);
    cell.h.leasing(false);
    SupervisorCell.Child a =
        cell.supervisor(
            "sup-k3-a", Files.createDirectories(dir.resolve("la")), dir.resolve("a.log"));
    SupervisorCell.Child b =
        cell.supervisor(
            "sup-k3-b", Files.createDirectories(dir.resolve("lb")), dir.resolve("b.log"));
    String body = SupervisorCell.tenantKill(B2World.TENANT);
    String token = cell.token("alice-oncall", "POST", SupervisorCell.KILLS, body);
    List<CompletableFuture<HttpResponse<String>>> answers = new ArrayList<>();
    boolean overlapped;
    try (Connection owner =
        hold(
            "select 1 from fuzegate.kill_switches where tenant_id = ? for share", B2World.TENANT)) {
      for (SupervisorCell.Child c : List.of(a, b)) {
        answers.add(
            CompletableFuture.supplyAsync(
                () -> {
                  try {
                    return cell.send(c, "POST", SupervisorCell.KILLS, body, token);
                  } catch (Exception e) {
                    throw new IllegalStateException(e);
                  }
                }));
      }
      overlapped = bothBlocked("%engage_tenant_kill%");
      owner.rollback();
    }
    List<String> ids = new ArrayList<>();
    for (CompletableFuture<HttpResponse<String>> f : answers) {
      HttpResponse<String> r = f.get(60, TimeUnit.SECONDS);
      assertThat(r.statusCode()).as(r.body()).isEqualTo(202);
      ids.add(SupervisorCell.text(SupervisorCell.json(r), "kill_id"));
    }
    assertThat(overlapped).as("both supervisors' kill calls blocked together").isTrue();
    assertThat(ids.get(0)).as("one token, one kill id").isEqualTo(ids.get(1));
    assertThat(ids.get(0)).matches("kill-[a-z2-7]{32}");
    assertThat(engagements(ids.get(0))).isEqualTo(1L);
    assertThat(tenantEngagements(B2World.TENANT)).isEqualTo(1L);
    assertThat(killState(B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED", "generation", 1L));
  }

  /**
   * AT-K3-02: after a human recovery, the same kill token replayed at another supervisor neither
   * halts the tenant again nor re-runs containment (the recorded kill was recovered later).
   */
  @Test
  @Tag("AT-K3-02")
  void aReplayAfterRecoveryNeitherReHaltsNorReContains(@TempDir Path dir) throws Exception {
    cell = new SupervisorCell("k3_after_recovery", dir);
    List<String> orders = cell.h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = cell.h.task(orders);
    DispatchHarness.Committed c = cell.h.committed(task, orders.get(0), 1_000, true);
    cell.h.leasing(false);
    Path logA = dir.resolve("a.log");
    Path logB = dir.resolve("b.log");
    SupervisorCell.Child a =
        cell.supervisor("sup-k3-a", Files.createDirectories(dir.resolve("la")), logA);
    SupervisorCell.Child b =
        cell.supervisor("sup-k3-b", Files.createDirectories(dir.resolve("lb")), logB);
    String body = SupervisorCell.tenantKill(B2World.TENANT);
    String token = cell.token("alice-oncall", "POST", SupervisorCell.KILLS, body);
    HttpResponse<String> kill = cell.send(a, "POST", SupervisorCell.KILLS, body, token);
    assertThat(kill.statusCode()).as(kill.body()).isEqualTo(202);
    String killId = SupervisorCell.text(SupervisorCell.json(kill), "kill_id");
    await(
        () ->
            (Long)
                    cell.h.world.single(
                        "select count(*) from fuzegate.containment_events where kill_id = ?"
                            + " and kind = 'AUTHORITY_REVOKED'",
                        killId)
                == 1L,
        "the kill's revocation");
    String recoveryBody = SupervisorCell.recovery(B2World.TENANT, 1);
    HttpResponse<String> recovered =
        cell.send(
            a,
            "POST",
            SupervisorCell.RECOVERIES,
            recoveryBody,
            cell.token("bob-lead", "POST", SupervisorCell.RECOVERIES, recoveryBody));
    assertThat(recovered.statusCode()).as(recovered.body()).isEqualTo(200);
    assertThat(killState(B2World.TENANT))
        .containsExactly(Map.of("state", "LIVE", "generation", 2L));

    HttpResponse<String> replay = cell.send(b, "POST", SupervisorCell.KILLS, body, token);
    assertThat(replay.statusCode()).as(replay.body()).isEqualTo(202);
    JsonObject answer = SupervisorCell.json(replay);
    assertThat(SupervisorCell.text(answer, "kill_id")).as("same kill").isEqualTo(killId);
    assertThat(SupervisorCell.text(answer, "outcome")).isEqualTo("ALREADY_RECORDED");
    Thread.sleep(5_000);
    assertThat(killState(B2World.TENANT))
        .as("never halted again")
        .containsExactly(Map.of("state", "LIVE", "generation", 2L));
    assertThat(SupervisorCell.ops(logB, "cut", B2World.TENANT)).as("no re-containment").isZero();
    assertThat(SupervisorCell.ops(logB, "stop", B2World.TENANT)).isZero();
    assertThat(tenantEngagements(B2World.TENANT)).isEqualTo(1L);
    // The binding made before the kill is never current again; nothing reaches the provider.
    assertThat(cell.h.dispatcher().dispatch(c.order())).isInstanceOf(DispatchResult.Refused.class);
    assertThat(cell.h.refunds(orders.get(0))).isEmpty();
  }

  /**
   * AT-K3-03: the same kill token replayed at a second supervisor while the supervisors have no
   * database: both latch the same id and stop the platform (denial); once the database returns the
   * kill converges to one engagement and one revocation.
   */
  @Test
  @Tag("AT-K3-03")
  void replaysDuringAnOutageConvergeToOneKill(@TempDir Path dir) throws Exception {
    cell = new SupervisorCell("k3_outage", dir);
    cell.h.leasing(false);
    Path logA = dir.resolve("a.log");
    Path logB = dir.resolve("b.log");
    SupervisorCell.Child a =
        cell.supervisor("sup-k3-a", Files.createDirectories(dir.resolve("la")), logA);
    SupervisorCell.Child b =
        cell.supervisor("sup-k3-b", Files.createDirectories(dir.resolve("lb")), logB);
    await(
        () -> cell.leasesHeldBy("sup-k3-a") + cell.leasesHeldBy("sup-k3-b") > 0, "a lease renewal");
    Thread.sleep(3_000); // a further tick refreshes both last-known operator registries
    String body = SupervisorCell.tenantKill(B2World.TENANT);
    String token = cell.token("alice-oncall", "POST", SupervisorCell.KILLS, body);
    List<String> ids = new ArrayList<>();
    try {
      cell.supervisorDatabase(false);
      for (SupervisorCell.Child c : List.of(a, b)) {
        HttpResponse<String> r = cell.send(c, "POST", SupervisorCell.KILLS, body, token);
        assertThat(r.statusCode()).as(r.body()).isEqualTo(202);
        JsonObject j = SupervisorCell.json(r);
        assertThat(SupervisorCell.text(j, "database")).isEqualTo("PENDING");
        ids.add(SupervisorCell.text(j, "kill_id"));
      }
      assertThat(ids.get(0)).as("one token, one kill id").isEqualTo(ids.get(1));
      await(
          () ->
              SupervisorCell.ops(logA, "stop", B2World.TENANT) >= 1
                  && SupervisorCell.ops(logB, "stop", B2World.TENANT) >= 1,
          "both platforms stopped without the database");
    } finally {
      cell.supervisorDatabase(true);
    }
    String id = ids.get(0);
    await(
        () ->
            killState(B2World.TENANT).equals(List.of(Map.of("state", "HALTED", "generation", 1L))),
        "the kill to be written");
    await(
        () ->
            (Long)
                    cell.h.world.single(
                        "select count(*) from fuzegate.containment_events where kill_id = ?"
                            + " and kind = 'AUTHORITY_REVOKED'",
                        id)
                == 1L,
        "the revocation");
    Thread.sleep(6_000);
    assertThat(engagements(id)).as("converged to one engagement").isEqualTo(1L);
    assertThat(tenantEngagements(B2World.TENANT)).isEqualTo(1L);
    assertThat(killState(B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED", "generation", 1L));
    for (SupervisorCell.Child c : List.of(a, b)) {
      await(
          () ->
              "WRITTEN"
                  .equals(
                      SupervisorCell.text(
                          SupervisorCell.json(cell.report(c, id, "alice-oncall")), "database")),
          "both supervisors to see the kill written");
    }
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
      Thread.sleep(200);
    }
    throw new AssertionError("timed out waiting for " + what);
  }
}
