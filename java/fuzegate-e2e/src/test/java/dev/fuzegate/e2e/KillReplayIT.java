package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.identity.OperatorTokens;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.supervisor.kill.OperatorKillIds;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * D-G3-03b replay paths through real supervisor JVMs ({@link SupervisorCell}): AT-K3-17 (a database
 * scope refusal through the admin route), AT-K3-19 and AT-K3-20 (a supervisor restarted with a
 * pending latch whose kill a human recovered meanwhile, with the recovery evidence readable or
 * not). Real PostgreSQL; the synthetic-actuator logs are the platform oracle, the synthetic
 * provider the effect oracle, and the executor's own lease check the dispatch oracle.
 */
@Tag("INV-10")
@Tag("GNG-07")
class KillReplayIT {

  private static final String GLOBEX = "tenant-globex";
  private SupervisorCell cell;

  @AfterEach
  void close() throws Exception {
    if (cell != null) {
      try {
        cell.recoveryEvidence(true);
      } finally {
        cell.close();
      }
    }
  }

  private long events(String killId, long afterSeq) throws Exception {
    return (Long)
        cell.h.world.single(
            "select count(*) from fuzegate.containment_events where kill_id = ? and seq > ?",
            killId,
            afterSeq);
  }

  private long recoverySeq() throws Exception {
    return (Long)
        cell.h.world.single(
            "select max(seq) from fuzegate.containment_events where tenant_id = ?"
                + " and kind = 'KILL_RECOVERED'",
            B2World.TENANT);
  }

  private boolean leaseCurrent(long generation) throws Exception {
    return cell.h.world.single(
            "select count(*) where fuzegate.kill_lease_current(?, ?)", B2World.TENANT, generation)
        == 1L;
  }

  private Instant renewedAt(String tenant) throws Exception {
    return Instant.ofEpochMilli(
        cell.h.world.single(
            "select (extract(epoch from renewed_at) * 1000)::bigint from fuzegate.kill_leases"
                + " where tenant_id = ?",
            tenant));
  }

  private static DispatchRefusal refusal(DispatchResult r) {
    return r instanceof DispatchResult.Refused refused ? refused.reason() : null;
  }

  private static boolean bool(JsonObject o, String name) {
    return o.get(name).map(v -> ((JsonBoolean) v).value()).orElse(false);
  }

  private static String step(JsonObject report, String name) {
    return SupervisorCell.text((JsonObject) report.get("steps").orElseThrow(), name);
  }

  // ------------------------------------------------------------------------------------------
  // 1. Scope refusal through the actual admin route
  // ------------------------------------------------------------------------------------------

  /**
   * AT-K3-17: the derived id of an authorized tenant kill is already bound (private fixture) to
   * another tenant's scope. Through the real admin route the database refuses it (FGK01): HTTP 409,
   * {@code REFUSED_SCOPE_CONFLICT}, nothing merged or engaged, the requested tenant's local denial
   * kept (latch pending, lease withheld, platform stopped) and no effect on the other tenant. The
   * same token again is refused by the per-process replay guard.
   */
  @Test
  @Tag("AT-K3-17")
  void aDatabaseScopeRefusalIsAnswered409KeepsDenialAndMergesNothing(@TempDir Path dir)
      throws Exception {
    cell = new SupervisorCell("k3_admin_conflict", dir);
    cell.h.world.owner(
        "insert into fuzegate.kill_switches (tenant_id, generation, state, reason_code)"
            + " values (?, 0, 'LIVE', 'PROVISIONED')",
        GLOBEX);
    cell.h.leasing(false);
    Path log = dir.resolve("s.log");
    SupervisorCell.Child s =
        cell.supervisor("sup-k3-s", Files.createDirectories(dir.resolve("ls")), log);
    await(() -> cell.leasesHeldBy("sup-k3-s") >= 2, "the supervisor to renew both leases");
    String body = SupervisorCell.tenantKill(B2World.TENANT);
    String token = cell.token("alice-oncall", "POST", SupervisorCell.KILLS, body);
    // The id the supervisor will derive from this verified request (the test issued the token).
    JWTClaimsSet claims = SignedJWT.parse(token).getJWTClaimsSet();
    String killId =
        OperatorKillIds.derive(
            claims.getIssuer(),
            claims.getJWTID(),
            claims.getStringClaim(OperatorTokens.CLAIM_REQUEST),
            claims.getStringClaim(ServiceTokens.CLAIM_BODY),
            B2World.TENANT,
            Optional.empty());
    // Private fixture: the id is already bound to the other tenant's scope.
    cell.h.world.owner(
        "insert into fuzegate.kill_identities (kill_id, tenant_id, scope, scope_id)"
            + " values (?, ?, 'TENANT', ?)",
        killId,
        GLOBEX,
        GLOBEX);

    HttpResponse<String> r = cell.send(s, "POST", SupervisorCell.KILLS, body, token);
    Instant answered = Instant.now();
    assertThat(r.statusCode()).as(r.body()).isEqualTo(409);
    JsonObject answer = SupervisorCell.json(r);
    assertThat(SupervisorCell.text(answer, "kill_id")).isEqualTo(killId);
    assertThat(SupervisorCell.text(answer, "database")).isEqualTo("REFUSED_SCOPE_CONFLICT");
    assertThat(SupervisorCell.text(answer, "outcome")).isEqualTo("LATCHED_ONLY");

    // Retained local denial for the requested tenant: latch pending, platform stopped.
    assertThat(bool(cell.killState(s, B2World.TENANT), "latch_pending")).isTrue();
    await(
        () ->
            SupervisorCell.ops(log, "cut", B2World.TENANT) >= 1
                && SupervisorCell.ops(log, "stop", B2World.TENANT) >= 1,
        "the requested tenant's platform stop");
    // The lease: the other tenant's is renewed after the answer, the requested tenant's is not.
    await(
        () -> renewedAt(GLOBEX).isAfter(answered.plusSeconds(2)),
        "a later renewal of the other tenant's lease");
    assertThat(renewedAt(B2World.TENANT))
        .as("the requested tenant's lease is withheld")
        .isBefore(answered);

    // The same token again: the per-process replay guard refuses it.
    HttpResponse<String> again = cell.send(s, "POST", SupervisorCell.KILLS, body, token);
    assertThat(again.statusCode()).as(again.body()).isEqualTo(401);

    // Nothing merged, nothing engaged, the other tenant untouched.
    assertThat(
            cell.h.world.query(
                "select tenant_id, scope, scope_id from fuzegate.kill_identities where kill_id = ?",
                killId))
        .containsExactly(Map.of("tenant_id", GLOBEX, "scope", "TENANT", "scope_id", GLOBEX));
    assertThat(events(killId, 0)).as("no event under the refused id").isZero();
    for (String tenant : List.of(B2World.TENANT, GLOBEX)) {
      assertThat(
              cell.h.world.query(
                  "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                  tenant))
          .containsExactly(Map.of("state", "LIVE", "generation", 0L));
    }
    assertThat(SupervisorCell.ops(log, "cut", GLOBEX)).isZero();
    assertThat(SupervisorCell.ops(log, "stop", GLOBEX)).isZero();
    JsonObject report = SupervisorCell.json(cell.report(s, killId, "alice-oncall"));
    assertThat(SupervisorCell.text(report, "database")).isEqualTo("REFUSED_SCOPE_CONFLICT");
    assertThat(step(report, "database")).isEqualTo("REFUSED_SCOPE_CONFLICT");
  }

  // ------------------------------------------------------------------------------------------
  // 3. Restart with a pending latch whose kill was recovered meanwhile
  // ------------------------------------------------------------------------------------------

  /**
   * AT-K3-19: supervisor B latched an operator kill while it had no database and stopped before
   * writing it. Supervisor A then received the same token, engaged and contained the kill, and a
   * human recovered the tenant. B restarts (a new JVM, the same latch file) while the recovery
   * evidence is readable: it writes the kill (ALREADY_RECORDED), finds it recovered, and neither
   * contains, revokes, cancels nor rotates again; its latch is settled and the tenant's lease is
   * renewed, so a refund committed after the recovery is dispatched.
   */
  @Test
  @Tag("AT-K3-19")
  void aRestartedSupervisorDoesNotReContainAKillRecoveredWhileItsLatchWasPending(@TempDir Path dir)
      throws Exception {
    restartedWithRecoveredPendingLatch(dir, true);
  }

  /**
   * AT-K3-20: as AT-K3-19, but the recovery evidence cannot be read when B restarts. B keeps
   * denial: its latch stays pending, the tenant's lease is withheld (the post-recovery refund is
   * refused, nothing reaches the provider) and the platform is stopped again, while the one-shot
   * steps (revocation, cancellation, rotation) wait for the evidence. Once the evidence is readable
   * B finds the kill recovered: its latch is settled, egress is not restored automatically, and the
   * refund dispatches once.
   */
  @Test
  @Tag("AT-K3-20")
  void aRestartedSupervisorKeepsDenialWhileRecoveryEvidenceIsUnavailable(@TempDir Path dir)
      throws Exception {
    restartedWithRecoveredPendingLatch(dir, false);
  }

  private void restartedWithRecoveredPendingLatch(Path dir, boolean evidence) throws Exception {
    cell = new SupervisorCell(evidence ? "k3_restart_ok" : "k3_restart_down", dir);
    cell.h.leasing(false);
    Path latchB = Files.createDirectories(dir.resolve("lb"));
    Path logA = dir.resolve("a.log");
    Path logB1 = dir.resolve("b1.log");
    Path logB2 = dir.resolve("b2.log");
    SupervisorCell.Child a =
        cell.supervisor("sup-k3-a", Files.createDirectories(dir.resolve("la")), logA);
    SupervisorCell.Child b = cell.supervisor("sup-k3-b", latchB, logB1);
    await(
        () -> cell.leasesHeldBy("sup-k3-a") + cell.leasesHeldBy("sup-k3-b") > 0, "a lease renewal");
    Thread.sleep(3_000); // a further tick refreshes both last-known operator registries
    String body = SupervisorCell.tenantKill(B2World.TENANT);
    String token = cell.token("alice-oncall", "POST", SupervisorCell.KILLS, body);
    String id;
    try {
      cell.supervisorDatabase(false);
      HttpResponse<String> r = cell.send(b, "POST", SupervisorCell.KILLS, body, token);
      assertThat(r.statusCode()).as(r.body()).isEqualTo(202);
      JsonObject j = SupervisorCell.json(r);
      assertThat(SupervisorCell.text(j, "database")).isEqualTo("PENDING");
      assertThat(SupervisorCell.text(j, "latch_persistence")).isEqualTo("DURABLE");
      id = SupervisorCell.text(j, "kill_id");
      await(() -> SupervisorCell.ops(logB1, "stop", B2World.TENANT) >= 1, "B's platform stop");
      b.close(); // B stops with its latch pending in its file
    } finally {
      cell.supervisorDatabase(true);
    }
    assertThat(Files.readString(latchB.resolve("kill-latches.txt"))).contains(id + " ");

    HttpResponse<String> engaged = cell.send(a, "POST", SupervisorCell.KILLS, body, token);
    assertThat(engaged.statusCode()).as(engaged.body()).isEqualTo(202);
    assertThat(SupervisorCell.text(SupervisorCell.json(engaged), "kill_id")).isEqualTo(id);
    // A's containment runs to its end (revocation, then its quiescence report, its last step), so
    // every event of this kill recorded after the recovery below can only come from B.
    await(
        () ->
            (Long)
                        cell.h.world.single(
                            "select count(*) from fuzegate.containment_events where kill_id = ?"
                                + " and kind = 'AUTHORITY_REVOKED'",
                            id)
                    == 1L
                && (Long)
                        cell.h.world.single(
                            "select count(*) from fuzegate.containment_events where kill_id = ?"
                                + " and kind = 'QUIESCENCE_REPORT'",
                            id)
                    >= 1L,
        "A's revocation and quiescence report");
    String recoveryBody = SupervisorCell.recovery(B2World.TENANT, 1);
    HttpResponse<String> recovered =
        cell.send(
            a,
            "POST",
            SupervisorCell.RECOVERIES,
            recoveryBody,
            cell.token("bob-lead", "POST", SupervisorCell.RECOVERIES, recoveryBody));
    assertThat(recovered.statusCode()).as(recovered.body()).isEqualTo(200);
    long recoverySeq = recoverySeq();
    await(() -> leaseCurrent(2), "A's lease renewal at the recovered generation");
    // A refund committed after the recovery (bound to generation 2).
    List<String> orders = cell.h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = cell.h.task(orders);
    cell.h.killGeneration = 2;
    DispatchHarness.Committed c = cell.h.committed(task, orders.get(0), 1_000, true);
    a.close(); // from now on only the restarted B renews leases
    if (!evidence) {
      cell.recoveryEvidence(false);
    }

    SupervisorCell.Child b2 = cell.supervisor("sup-k3-b", latchB, logB2);
    if (evidence) {
      await(
          () -> !bool(cell.killState(b2, B2World.TENANT), "latch_pending"),
          "B's latch to be settled");
      JsonObject report = SupervisorCell.json(cell.report(b2, id, "alice-oncall"));
      assertThat(SupervisorCell.text(report, "outcome")).isEqualTo("ALREADY_RECORDED");
      assertThat(SupervisorCell.text(report, "database")).isEqualTo("WRITTEN");
      assertThat(SupervisorCell.text(report, "deferred"))
          .isEqualTo("NOT_APPLICABLE_RECOVERED_REPLAY");
      await(
          () -> cell.leasesHeldBy("sup-k3-b") >= 1 && leaseCurrent(2),
          "B's renewal of the recovered tenant's lease");
      assertThat(refusal(cell.h.dispatcher().dispatch(c.order()))).isNull();
      assertThat(cell.h.refunds(orders.get(0))).hasSize(1);
    } else {
      await(
          () ->
              "UNAVAILABLE"
                  .equals(
                      step(
                          SupervisorCell.json(cell.report(b2, id, "alice-oncall")),
                          "replay_evidence")),
          "B's evidence read to fail");
      // Denial kept: A's last lease runs out and B does not renew it.
      await(() -> !leaseCurrent(2), "the tenant's lease to lapse");
      assertThat(bool(cell.killState(b2, B2World.TENANT), "latch_pending")).isTrue();
      assertThat(refusal(cell.h.dispatcher().dispatch(c.order())))
          .isEqualTo(DispatchRefusal.KILL_LEASE_EXPIRED);
      assertThat(cell.h.refunds(orders.get(0))).isEmpty();
      await(
          () -> SupervisorCell.ops(logB2, "stop", B2World.TENANT) >= 1,
          "B's conservative platform stop");
      JsonObject held = SupervisorCell.json(cell.report(b2, id, "alice-oncall"));
      assertThat(SupervisorCell.text(held, "database")).isEqualTo("WRITTEN");
      assertThat(SupervisorCell.text(held, "deferred"))
          .isEqualTo("HELD_REPLAY_EVIDENCE_UNAVAILABLE");
      assertThat(events(id, recoverySeq)).as("no one-shot step while unresolved").isZero();

      cell.recoveryEvidence(true);
      await(
          () -> !bool(cell.killState(b2, B2World.TENANT), "latch_pending"),
          "B's latch to be settled by the evidence");
      JsonObject settled = SupervisorCell.json(cell.report(b2, id, "alice-oncall"));
      assertThat(SupervisorCell.text(settled, "deferred"))
          .isEqualTo("NOT_APPLICABLE_RECOVERED_REPLAY");
      await(() -> leaseCurrent(2), "B's renewal of the recovered tenant's lease");
      assertThat(SupervisorCell.ops(logB2, "restore", B2World.TENANT))
          .as("egress is never restored automatically")
          .isZero();
      assertThat(refusal(cell.h.dispatcher().dispatch(c.order()))).isNull();
      assertThat(cell.h.refunds(orders.get(0))).hasSize(1);
    }
    assertThat(events(id, recoverySeq))
        .as("no containment, revocation, cancellation or rotation after the recovery")
        .isZero();
    assertThat(
            cell.h.world.query(
                "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                B2World.TENANT))
        .containsExactly(Map.of("state", "LIVE", "generation", 2L));
    if (evidence) {
      assertThat(SupervisorCell.ops(logB2, "cut", B2World.TENANT)).isZero();
      assertThat(SupervisorCell.ops(logB2, "stop", B2World.TENANT)).isZero();
    }
    assertThat(SupervisorCell.ops(logB2, "restore", B2World.TENANT)).isZero();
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
