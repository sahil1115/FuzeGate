package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import dev.fuzegate.testing.DbRole;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 11 kill path at the database (real PostgreSQL, the supervisor's own role, the executor's
 * production dispatcher and the synthetic provider as the independent effect record): kill
 * generations and the deny latch, privileges, independence from the task evidence journal
 * (Checkpoint C2 observation R2), the bounded wait against an in-progress fence, revocation of
 * unexecuted authority, UNKNOWN holds kept, human recovery and the containment journal.
 */
@Tag("INV-10")
@Tag("GNG-07")
class KillPathIT {

  private DispatchHarness h;

  @AfterEach
  void close() throws Exception {
    if (h != null) {
      h.close();
    }
  }

  // --------------------------------------------------------------------------------- helpers

  static Map<String, Object> engage(DispatchHarness h, String killId, String tenant)
      throws SQLException {
    try (Connection c = h.world.connect(DbRole.SUPERVISOR)) {
      return row(
          c,
          "select * from fuzegate.engage_tenant_kill(?, ?, 'op-p11', 'OPERATOR_HALT', now())",
          killId,
          tenant);
    }
  }

  /** The revocation's recorded result, as text values. */
  static Map<String, String> revoke(DispatchHarness h, String killId) throws SQLException {
    Map<String, String> result = new LinkedHashMap<>();
    try (Connection c = h.world.connect(DbRole.SUPERVISOR);
        PreparedStatement s =
            c.prepareStatement(
                "select key, value from jsonb_each_text("
                    + "fuzegate.revoke_contained_authority(?, 'fuzegate-supervisor'))")) {
      s.setString(1, killId);
      try (ResultSet r = s.executeQuery()) {
        while (r.next()) {
          result.put(r.getString(1), r.getString(2));
        }
      }
    }
    return result;
  }

  static Map<String, Object> recover(DispatchHarness h, String subject, long expected)
      throws SQLException {
    try (Connection c = h.world.connect(DbRole.SUPERVISOR)) {
      return row(
          c,
          "select * from fuzegate.recover_tenant_kill(?, ?, ?, 'https://operators.p11.test', ?,"
              + " 'OPERATOR_RECOVERY')",
          "recovery-" + UUID.randomUUID(),
          B2World.TENANT,
          expected,
          subject);
    }
  }

  static void operators(DispatchHarness h) throws SQLException {
    h.world.owner(
        "insert into fuzegate.operators (issuer, subject, tenant_id, operator_id, may_kill,"
            + " may_recover, status) values"
            + " ('https://operators.p11.test', 'kill-only', ?, 'op-kill', true, false, 'ACTIVE'),"
            + " ('https://operators.p11.test', 'recoverer', ?, 'op-recover', false, true, 'ACTIVE')"
            + " on conflict do nothing",
        B2World.TENANT,
        B2World.TENANT);
  }

  static Map<String, Object> row(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      try (ResultSet r = s.executeQuery()) {
        r.next();
        Map<String, Object> row = new LinkedHashMap<>();
        for (int i = 1; i <= r.getMetaData().getColumnCount(); i++) {
          row.put(r.getMetaData().getColumnLabel(i), r.getObject(i));
        }
        return row;
      }
    }
  }

  static String sqlState(DispatchHarness h, DbRole role, String sql, Object... args) {
    try (Connection c = h.world.connect(role)) {
      B2World.exec(c, sql, args);
      return "OK";
    } catch (SQLException e) {
      return e.getSQLState();
    }
  }

  private String hold(String actionId) throws SQLException {
    return (String)
        h.world
            .query("select state from fuzegate.reservations where action_id = ?", actionId)
            .get(0)
            .get("state");
  }

  private static DispatchRefusal refusal(DispatchResult result) {
    return result instanceof DispatchResult.Refused r ? r.reason() : null;
  }

  // ----------------------------------------------------------------------------------- tests

  /**
   * AT-KILL-01: generations only move by one, a kill is a latch (a second kill of a HALTED tenant
   * changes nothing), and no runtime role can write kill state or leases directly: the supervisor
   * only through its functions, the broker, executor and control plane not at all.
   */
  @Test
  @Tag("AT-KILL-01")
  @Tag("AT-KILL-04")
  void killGenerationsAreMonotonicAndOnlyTheKillFunctionsWriteThem() throws Exception {
    h = new DispatchHarness("p11_generations", true);
    Map<String, Object> first = engage(h, "kill-" + UUID.randomUUID(), B2World.TENANT);
    assertThat(first).containsEntry("outcome", "ENGAGED").containsEntry("kill_generation", 1L);
    Map<String, Object> second = engage(h, "kill-" + UUID.randomUUID(), B2World.TENANT);
    assertThat(second)
        .containsEntry("outcome", "ALREADY_HALTED")
        .containsEntry("kill_generation", 1L);
    // Replaying the same kill id returns the recorded result, never a second change.
    String replayed = "kill-" + UUID.randomUUID();
    engage(h, replayed, "tenant-globex");
    assertThat(engage(h, replayed, "tenant-globex")).containsEntry("outcome", "ALREADY_RECORDED");
    // The database refuses any generation change that is not exactly +1, even from the owner.
    assertThatThrownBy(
            () ->
                h.world.owner(
                    "update fuzegate.kill_switches set generation = generation + 2,"
                        + " state = 'LIVE' where tenant_id = ?",
                    B2World.TENANT))
        .isInstanceOf(SQLException.class)
        .hasMessageContaining("increments the generation by one");
    Map<String, String> writes = new LinkedHashMap<>();
    String update =
        "update fuzegate.kill_switches set generation = generation + 1, state = 'LIVE'"
            + " where tenant_id = ?";
    String lease =
        "insert into fuzegate.kill_leases (tenant_id, generation, holder, renewed_at, expires_at)"
            + " values (?, 1, 'x', now(), now() + interval '1 minute') on conflict (tenant_id)"
            + " do update set generation = 1";
    for (DbRole role : List.of(DbRole.SUPERVISOR, DbRole.BROKER, DbRole.EXECUTOR, DbRole.CONTROL)) {
      writes.put(role + ".kill_switches", sqlState(h, role, update, B2World.TENANT));
      writes.put(role + ".kill_leases", sqlState(h, role, lease, B2World.TENANT));
      writes.put(
          role + ".containment_events",
          sqlState(h, role, "delete from fuzegate.containment_events"));
    }
    for (DbRole role : List.of(DbRole.BROKER, DbRole.EXECUTOR, DbRole.CONTROL)) {
      writes.put(
          role + ".engage",
          sqlState(
              h,
              role,
              "select fuzegate.engage_tenant_kill('kill-x', ?, 'a', 'B_C', now())",
              B2World.TENANT));
      writes.put(
          role + ".recover",
          sqlState(
              h,
              role,
              "select fuzegate.recover_tenant_kill('r', ?, 1, 'i', 's', 'B_C')",
              B2World.TENANT));
      writes.put(
          role + ".renew",
          sqlState(h, role, "select fuzegate.renew_kill_leases('x', 60, array[]::text[])"));
    }
    assertThat(writes.values()).containsOnly("42501");
    assertThat(
            h.world.query(
                "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED", "generation", 1L));
    h.world.evidence("kill-generations", Map.of("privileges", writes));
  }

  /**
   * Checkpoint C2 observation R2 fixed: while the evidence journal refuses appends, and while its
   * ordering lock is held, the kill still commits at once (it appends to its own containment
   * journal). Its evidence copy lands once the journal accepts it. A fence holding the kill-switch
   * row makes the kill wait at most its lock timeout, then fail (the supervisor then keeps it
   * latched and lets leases run out), never wait indefinitely.
   */
  @Test
  @Tag("AT-KILL-08")
  @Tag("FS-04")
  void theKillPathDoesNotDependOnTheEvidenceJournal() throws Exception {
    h = new DispatchHarness("p11_journal", true);
    long records = h.world.single("select count(*) from fuzegate.evidence_records");
    Map<String, Object> evidence = new LinkedHashMap<>();

    h.journalDown();
    long start = System.nanoTime();
    Map<String, Object> down;
    try {
      down = engage(h, "kill-" + UUID.randomUUID(), B2World.TENANT);
      assertThat(sqlState(h, DbRole.SUPERVISOR, "select fuzegate.mirror_containment_evidence(10)"))
          .isNotEqualTo("OK");
    } finally {
      h.journalUp();
    }
    long downMillis = (System.nanoTime() - start) / 1_000_000;
    assertThat(down).containsEntry("outcome", "ENGAGED");
    assertThat(h.world.single("select count(*) from fuzegate.evidence_records")).isEqualTo(records);
    evidence.put("kill_while_journal_refuses_ms", downMillis);

    // Stalled: another session holds the tenant's evidence ordering lock.
    h.world.owner(
        "insert into fuzegate.kill_switches (tenant_id, generation, state, reason_code)"
            + " values ('tenant-globex', 0, 'LIVE', 'PROVISIONED')");
    try (Connection holder = h.world.connect(DbRole.EXECUTOR);
        PreparedStatement lock =
            holder.prepareStatement(
                "select pg_advisory_lock(hashtextextended('fuzegate:evidence:' || ?, 0))")) {
      lock.setString(1, "tenant-globex");
      lock.execute();
      start = System.nanoTime();
      Map<String, Object> stalled = engage(h, "kill-" + UUID.randomUUID(), "tenant-globex");
      evidence.put("kill_while_journal_stalled_ms", (System.nanoTime() - start) / 1_000_000);
      assertThat(stalled).containsEntry("outcome", "ENGAGED");
    }
    // The mirror copies both kills into the tenant streams once the journal accepts appends.
    try (Connection c = h.world.connect(DbRole.SUPERVISOR)) {
      assertThat(
              ((Number) row(c, "select fuzegate.mirror_containment_evidence(10) as n").get("n"))
                  .intValue())
          .isGreaterThanOrEqualTo(2);
    }
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.evidence_records where record_type = 'KILL_STATE'"))
        .isGreaterThanOrEqualTo(2);

    // A fence transaction holding the kill-switch row (FOR SHARE) makes the kill wait at most its
    // lock timeout: bounded, then a clean failure for the supervisor to latch.
    h.world.owner(
        "insert into fuzegate.kill_switches (tenant_id, generation, state, reason_code)"
            + " values ('tenant-initech', 0, 'LIVE', 'PROVISIONED')");
    ExecutorService pool = Executors.newSingleThreadExecutor();
    try (Connection fence = h.world.connect(DbRole.MIGRATOR)) {
      fence.setAutoCommit(false);
      B2World.exec(
          fence,
          "select 1 from fuzegate.kill_switches where tenant_id = 'tenant-initech' for share");
      start = System.nanoTime();
      Future<String> blocked =
          pool.submit(
              () -> {
                try {
                  engage(h, "kill-" + UUID.randomUUID(), "tenant-initech");
                  return "ENGAGED";
                } catch (SQLException e) {
                  return e.getSQLState();
                }
              });
      String outcome = blocked.get(30, TimeUnit.SECONDS);
      long waited = (System.nanoTime() - start) / 1_000_000;
      fence.rollback();
      assertThat(outcome).isEqualTo("55P03");
      assertThat(waited).isBetween(2_500L, 10_000L);
      evidence.put("kill_behind_held_fence_ms", waited);
    } finally {
      pool.shutdownNow();
    }
    h.world.evidence("kill-journal-independence", evidence);
  }

  /**
   * AT-KILL-01, AT-TASK-27: a run kill and a fence are ordered at the run row. While a fence
   * transaction is open, the run kill waits (at most its lock timeout, then fails cleanly for the
   * supervisor to latch); once the fence commits, the run kill commits after it, so that dispatch
   * is in flight at the cut and every later fence of the run is refused.
   */
  @Test
  @Tag("AT-KILL-01")
  @Tag("AT-TASK-27")
  void aRunKillIsOrderedAgainstAnInProgressFence() throws Exception {
    h = new DispatchHarness("p11_run_fence", true);
    List<String> orders = h.world.orders(2, 20_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed first = h.committed(task, orders.get(0), 1_000, true);
    DispatchHarness.Committed second = h.committed(task, orders.get(1), 1_000, true);
    DispatchHarness.SqlClaim claim = h.sqlClaim(first.order().intent().id().value(), "w-order");
    ExecutorService pool = Executors.newSingleThreadExecutor();
    String whileOpen;
    long waited;
    try (Connection fence = h.world.connect(DbRole.EXECUTOR)) {
      fence.setAutoCommit(false);
      assertThat(h.sqlFenceIn(fence, first.ready(), claim)).isEqualTo("FENCED");
      long start = System.nanoTime();
      Future<String> kill =
          pool.submit(
              () -> {
                try (Connection c = h.world.connect(DbRole.SUPERVISOR)) {
                  return (String)
                      row(
                              c,
                              "select outcome from fuzegate.engage_run_kill(?, ?, ?, 'op-p11',"
                                  + " 'OPERATOR_RUN_HALT', now())",
                              "kill-" + UUID.randomUUID(),
                              B2World.TENANT,
                              DispatchHarness.RUN)
                          .get("outcome");
                } catch (SQLException e) {
                  return e.getSQLState();
                }
              });
      whileOpen = kill.get(30, TimeUnit.SECONDS);
      waited = (System.nanoTime() - start) / 1_000_000;
      fence.commit();
    } finally {
      pool.shutdownNow();
    }
    // The run kill could not overtake the open fence: it waited, then failed on its lock timeout.
    assertThat(whileOpen).isEqualTo("55P03");
    assertThat(waited).isGreaterThanOrEqualTo(2_500L);
    Map<String, Object> after;
    try (Connection c = h.world.connect(DbRole.SUPERVISOR)) {
      after =
          row(
              c,
              "select * from fuzegate.engage_run_kill(?, ?, ?, 'op-p11', 'OPERATOR_RUN_HALT',"
                  + " now())",
              "kill-" + UUID.randomUUID(),
              B2World.TENANT,
              DispatchHarness.RUN);
    }
    assertThat(after).containsEntry("outcome", "ENGAGED");
    Instant cut = ((java.sql.Timestamp) after.get("engaged_at")).toInstant();
    java.sql.Timestamp fenced =
        (java.sql.Timestamp)
            h.world
                .query(
                    "select fenced_at from fuzegate.executor_dispatches where action_id = ?",
                    first.actionId())
                .get(0)
                .get("fenced_at");
    assertThat(fenced.toInstant()).isBefore(cut);
    // Every later fence of the run is refused (the run is revoked).
    DispatchHarness.SqlClaim later = h.sqlClaim(second.order().intent().id().value(), "w-later");
    assertThat(h.sqlFence(second.ready(), later)).isEqualTo("RUN_NOT_ACTIVE");
    h.world.evidence("run-kill-ordering", Map.of("run_kill_wait_ms", waited));
  }

  /**
   * AT-KILL-05, TINV-13: a kill denies every queued dispatch at the fence (never sent, provider
   * untouched) and revokes the scope's unexecuted authority: every approval not behind a fenced
   * dispatch is invalidated (pending, approved-unclaimed, claimed by a never-fenced intent),
   * actions awaiting approval are cancelled and unclaimed grants revoked. An UNKNOWN hold stays
   * held and its history is kept. Recovery needs an operator with the recovery permission, the
   * reviewed generation and a recorded revocation; it moves the generation again, so nothing bound
   * before the kill is ever current.
   */
  @Test
  @Tag("AT-KILL-05")
  @Tag("TINV-13")
  @Tag("AT-TASK-29")
  void aKillRevokesUnexecutedAuthorityKeepsUnknownHoldsAndNeedsHumanRecovery() throws Exception {
    h = new DispatchHarness("p11_revocation", true);
    operators(h);
    List<String> orders = h.world.orders(5, 20_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Pending pending = h.pending(task, orders.get(0), 1_000);
    DispatchHarness.Pending approved = h.pending(task, orders.get(1), 1_000);
    h.approve(approved);
    DispatchHarness.Committed queued = h.committed(task, orders.get(2), 1_000, true);
    DispatchHarness.Committed unknown = h.committed(task, orders.get(3), 1_000, true);
    // The UNKNOWN effect: fenced and recorded UNKNOWN by the owning role (a lost reply).
    DispatchHarness.SqlClaim claim = h.sqlClaim(unknown.order().intent().id().value(), "w-p11");
    assertThat(h.sqlFence(unknown.ready(), claim)).isEqualTo("FENCED");
    assertThat(h.sqlRecordLate(unknown, dev.fuzegate.contracts.model.ExecutionOutcome.UNKNOWN))
        .isEqualTo("RECORDED");
    long accesses = h.accesses(orders.get(2));
    String unknownHold = hold(unknown.actionId());
    assertThat(unknownHold).isIn("HELD", "HELD_UNKNOWN");

    String killId = "kill-" + UUID.randomUUID();
    assertThat(engage(h, killId, B2World.TENANT)).containsEntry("outcome", "ENGAGED");
    // The queued intent is refused before any send: KILLED, provider untouched.
    RefundDispatcher executor = h.dispatcher();
    assertThat(refusal(executor.dispatch(queued.order()))).isEqualTo(DispatchRefusal.KILLED);
    assertThat(h.refunds(orders.get(2))).isEmpty();
    assertThat(h.accesses(orders.get(2))).isEqualTo(accesses);
    // Recovery before revocation is refused.
    assertThat(recover(h, "recoverer", 1)).containsEntry("outcome", "REVOCATION_INCOMPLETE");
    Map<String, String> revoked = revoke(h, killId);
    // Pending, approved-unclaimed and claimed-but-unfenced approvals; the fenced one is kept.
    assertThat(revoked)
        .containsEntry("approvals_invalidated", "3")
        .containsEntry("actions_cancelled_awaiting_approval", "2")
        .containsEntry("grants_revoked", "1")
        .containsEntry("claimed_unfenced_grants_voided", "1")
        .containsEntry("delegation_placeholders", "NONE_SUPPORTED");
    assertThat(revoke(h, killId)).containsEntry("replayed", "true");
    assertThat(h.actionState(pending.actionId())).isEqualTo("CANCELLED");
    assertThat(h.actionState(approved.actionId())).isEqualTo("CANCELLED");
    assertThat(h.approvalStatus(pending.approvalId())).isEqualTo("INVALIDATED");
    assertThat(h.approvalStatus(approved.approvalId())).isEqualTo("INVALIDATED");
    // The UNKNOWN hold and its history are untouched.
    assertThat(hold(unknown.actionId())).isEqualTo(unknownHold);

    // Recovery: only with the recovery permission, only at the reviewed generation.
    assertThat(recover(h, "kill-only", 1)).containsEntry("outcome", "NOT_AUTHORIZED");
    assertThat(recover(h, "recoverer", 0)).containsEntry("outcome", "GENERATION_MOVED");
    assertThat(recover(h, "recoverer", 1))
        .containsEntry("outcome", "RECOVERED")
        .containsEntry("kill_generation", 2L);
    // Nothing bound before the kill is current again, even with a fresh lease.
    h.renewLeases();
    assertThat(h.dispatcher().dispatch(queued.order())).isInstanceOf(DispatchResult.Refused.class);
    assertThat(h.refunds(orders.get(2))).isEmpty();
    assertThat(hold(unknown.actionId())).isEqualTo(unknownHold);

    // The containment journal: a per-tenant chain whose hashes recompute from the stored bodies.
    List<Map<String, Object>> events =
        h.world.query(
            "select seq, kind, prev_hash, record_hash, body from fuzegate.containment_events"
                + " where tenant_id = ? order by seq",
            B2World.TENANT);
    assertThat(events.stream().map(e -> e.get("kind")).toList())
        .containsSubsequence("KILL_ENGAGED", "AUTHORITY_REVOKED", "KILL_RECOVERED");
    String previous = "sha256:" + "0".repeat(64);
    for (Map<String, Object> e : events) {
      assertThat(e.get("prev_hash")).isEqualTo(previous);
      byte[] body = (byte[]) e.get("body");
      MessageDigest sha = MessageDigest.getInstance("SHA-256");
      sha.update("fuzegate:containment:v1\n".getBytes(StandardCharsets.UTF_8));
      String hash = "sha256:" + HexFormat.of().formatHex(sha.digest(body));
      assertThat(e.get("record_hash")).isEqualTo(hash);
      previous = hash;
    }
    List<String> kinds = new ArrayList<>();
    events.forEach(e -> kinds.add((String) e.get("kind")));
    h.world.evidence(
        "kill-revocation-recovery", Map.of("revocation", revoked, "containment_journal", kinds));
  }
}
