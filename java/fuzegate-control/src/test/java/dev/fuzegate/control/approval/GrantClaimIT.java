package dev.fuzegate.control.approval;

import static dev.fuzegate.control.ControlWorld.ALICE;
import static dev.fuzegate.control.ControlWorld.human;
import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.ControlWorld;
import dev.fuzegate.control.approval.GrantClaims.Claim;
import dev.fuzegate.control.approval.GrantClaims.Outcome;
import dev.fuzegate.domain.approval.ApprovalFixture;
import dev.fuzegate.domain.approval.ApprovalRules.Decision;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import dev.fuzegate.testing.DbRole;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Single-use grant consumption bound to one durable execution attempt (AT-APPR-03, ADV-06, ADV-07):
 * exactly one of several racing executors claims a grant; a consumer that crashed after committing
 * reuses its attempt; a crash before the commit leaves the grant unclaimed; revoked, expired,
 * stale-task, replayed or wrong-executor claims are refused.
 */
class GrantClaimIT {

  private static final ControlWorld WORLD = new ControlWorld("claims");
  private static final ExecutorId EXECUTOR = new ExecutorId(ControlWorld.EXECUTOR);

  /**
   * An approved refund whose action the broker's stand-in moved to READY.
   *
   * @param task task
   * @param refund refund
   * @param grant signed grant
   * @param approvalId approval
   */
  record Approved(
      TaskContract task, ApprovalFixture.Refund refund, SignedGrant grant, String approvalId) {}

  private static Approved approved(ApprovalService approvals) throws SQLException {
    TaskContract task = WORLD.newActiveTask();
    ApprovalFixture.Refund refund = ControlWorld.fixture(task, 2).build();
    WORLD.awaitingApproval(refund);
    String id =
        approvals
            .open(
                new ApprovalService.OpenRequest(
                    refund.envelope(),
                    refund.action(),
                    refund.refund(),
                    refund.decision(),
                    Optional.empty()))
            .approvalId();
    approvals.decide(
        human(ALICE),
        id,
        Decision.APPROVE,
        refund.preview().digest(),
        Map.of(ConfirmationField.TARGET, "order-A-1", ConfirmationField.AMOUNT, "25.00 USD"));
    WORLD.moveAction(refund.action().actionId().value(), "READY");
    return new Approved(task, refund, grant(id), id);
  }

  private static SignedGrant grant(String approvalId) throws SQLException {
    List<Object> row =
        WORLD
            .query(
                "select canonical_body, signing_key_id, signature from fuzegate.approval_grants"
                    + " where approval_id = ?",
                approvalId)
            .get(0);
    return new SignedGrant(
        Contracts.parseTrusted(
            (byte[]) row.get(0), ApprovalGrant.SCHEMA, ApprovalGrant::fromFields),
        (String) row.get(1),
        (String) row.get(2));
  }

  private static Claim claim(DbRole role, SignedGrant grant, ExecutorId executor, String attempt)
      throws SQLException {
    try (Connection c = WORLD.connect(role)) {
      c.setAutoCommit(false);
      Claim claim = GrantClaims.claim(c, grant, executor, attempt);
      c.commit();
      return claim;
    }
  }

  @Test
  @Tag("AT-APPR-03")
  @Tag("AT-APPR-04")
  void aGrantIsClaimedOnceForOneAttemptAndReusedOnlyByThatAttempt() throws SQLException {
    Approved a = approved(WORLD.approvals());
    assertThat(
            new GrantVerifier(WORLD.trust, Duration.ofSeconds(5))
                .verify(a.grant(), a.refund().envelope(), EXECUTOR, Instant.now())
                .valid())
        .isTrue();
    String attempt = GrantClaims.firstAttemptId(a.refund().action().actionId());
    assertThat(claim(DbRole.EXECUTOR, a.grant(), EXECUTOR, attempt))
        .isEqualTo(new Claim(Outcome.CLAIMED, Optional.of(attempt)));
    assertThat(claim(DbRole.EXECUTOR, a.grant(), EXECUTOR, attempt))
        .isEqualTo(new Claim(Outcome.REUSED, Optional.of(attempt)));
    assertThat(claim(DbRole.BROKER, a.grant(), EXECUTOR, "att-other").outcome())
        .isEqualTo(Outcome.GRANT_CONSUMED);
    assertThat(
            claim(DbRole.EXECUTOR, a.grant(), new ExecutorId("executor-other"), attempt).outcome())
        .isEqualTo(Outcome.WRONG_EXECUTOR);
    assertThat(
            WORLD.count(
                "select count(*) from fuzegate.execution_attempts where action_id = ?",
                a.refund().action().actionId().value()))
        .isEqualTo(1);
    assertThat(
            WORLD.single(
                "select consumed_by_attempt_id from fuzegate.approval_grants where approval_id = ?",
                a.approvalId()))
        .isEqualTo(attempt);
  }

  /** ADV-06: a grant presented with another grant's payload, or unknown, is refused. */
  @Test
  @Tag("ADV-06")
  @Tag("AT-TASK-24")
  void anotherGrantsPayloadOrAnUnknownGrantIsRefused() throws SQLException {
    ApprovalService approvals = WORLD.approvals();
    Approved a = approved(approvals);
    Approved b = approved(approvals);
    SignedGrant mixed =
        new SignedGrant(b.grant().grant(), a.grant().keyId(), a.grant().signature());
    assertThat(
            new GrantVerifier(WORLD.trust, Duration.ofSeconds(5))
                .verify(mixed, b.refund().envelope(), EXECUTOR, Instant.now())
                .rejection())
        .contains(GrantVerifier.Rejection.BAD_SIGNATURE);
    // Replaying task A's grant for task B's action: the envelope binding names the task and action.
    GrantVerifier.Result replay =
        new GrantVerifier(WORLD.trust, Duration.ofSeconds(5))
            .verify(a.grant(), b.refund().envelope(), EXECUTOR, Instant.now());
    assertThat(replay.rejection()).contains(GrantVerifier.Rejection.BINDING_MISMATCH);
    assertThat(replay.changedFields()).contains("task", "action_id");
    try (Connection c = WORLD.connect(DbRole.EXECUTOR)) {
      c.setAutoCommit(false);
      var s = c.prepareStatement("select outcome from fuzegate.claim_approval_grant(?, ?, ?, ?)");
      s.setString(1, a.grant().grant().id().value());
      s.setString(2, b.grant().grant().payloadDigest().value());
      s.setString(3, EXECUTOR.value());
      s.setString(4, "att-mixed");
      try (var r = s.executeQuery()) {
        r.next();
        assertThat(r.getString(1)).isEqualTo("GRANT_MISMATCH");
      }
      s.setString(1, "grant-unknown");
      try (var r = s.executeQuery()) {
        r.next();
        assertThat(r.getString(1)).isEqualTo("GRANT_UNKNOWN");
      }
      s.close();
      c.rollback();
    }
  }

  @Test
  @Tag("AT-APPR-03")
  @Tag("ADV-07")
  void racingExecutorsClaimExactlyOnce() throws Exception {
    Approved a = approved(WORLD.approvals());
    int racers = 8;
    CyclicBarrier start = new CyclicBarrier(racers);
    ExecutorService pool = Executors.newFixedThreadPool(racers);
    List<Future<Claim>> futures = new ArrayList<>();
    for (int i = 0; i < racers; i++) {
      String attempt = "att-race-" + i;
      futures.add(
          pool.submit(
              () -> {
                start.await(10, TimeUnit.SECONDS);
                return claim(DbRole.EXECUTOR, a.grant(), EXECUTOR, attempt);
              }));
    }
    List<Claim> claims = new ArrayList<>();
    for (Future<Claim> f : futures) {
      claims.add(f.get(30, TimeUnit.SECONDS));
    }
    pool.shutdown();
    assertThat(claims.stream().filter(c -> c.outcome() == Outcome.CLAIMED)).hasSize(1);
    assertThat(claims.stream().filter(c -> c.outcome() == Outcome.GRANT_CONSUMED))
        .hasSize(racers - 1);
    String winner =
        claims.stream()
            .filter(c -> c.outcome() == Outcome.CLAIMED)
            .findFirst()
            .orElseThrow()
            .attemptId()
            .orElseThrow();
    assertThat(
            WORLD.query(
                "select attempt_id from fuzegate.execution_attempts where grant_id = ?",
                a.grant().grant().id().value()))
        .containsExactly(List.of(winner));
  }

  @Test
  @Tag("FS-09")
  void revokedExpiredAndStaleTaskGrantsCannotBeClaimed() throws Exception {
    // Revoked (for example by a version change) before it was claimed.
    Approved revoked = approved(WORLD.approvals());
    WORLD.as(
        DbRole.CONTROL,
        "update fuzegate.approval_grants set revoked_at = now(), revocation_reason = 'TEST'"
            + " where approval_id = ?",
        revoked.approvalId());
    assertThat(claim(DbRole.EXECUTOR, revoked.grant(), EXECUTOR, "att-revoked").outcome())
        .isEqualTo(Outcome.GRANT_REVOKED);

    // The task moved on (pause): the grant's generation is no longer current.
    Approved stale = approved(WORLD.approvals());
    WORLD.owner(
        "update fuzegate.tasks set lifecycle_state = 'PAUSED', lifecycle_generation = 3"
            + " where task_id = ?",
        stale.task().taskId().value());
    assertThat(claim(DbRole.EXECUTOR, stale.grant(), EXECUTOR, "att-stale").outcome())
        .isEqualTo(Outcome.TASK_STALE);

    // Expired by the database clock.
    Approved expiring =
        approved(
            WORLD.approvals(
                new ApprovalService.Settings(Duration.ofMinutes(15), 100, 1_000),
                Duration.ofSeconds(1)));
    for (int i = 0;
        i < 100
            && WORLD.count(
                    "select count(*) from fuzegate.approval_grants where approval_id = ?"
                        + " and expires_at <= now()",
                    expiring.approvalId())
                == 0;
        i++) {
      Thread.sleep(50);
    }
    assertThat(claim(DbRole.EXECUTOR, expiring.grant(), EXECUTOR, "att-expired").outcome())
        .isEqualTo(Outcome.GRANT_EXPIRED);
    // A revoked grant can never be consumed afterwards, and a consumed one never revoked.
    assertThat(
            WORLD.count(
                "select count(*) from fuzegate.approval_grants"
                    + " where consumed_by_attempt_id is not null and revoked_at is not null"))
        .isZero();
  }

  /**
   * A consumer process dies around the claim's commit. Before the commit nothing was claimed and a
   * retry claims afresh; after the commit a retry with the same (derived) attempt id reuses that
   * attempt and any other attempt is refused: crash recovery never authorizes a second effect.
   */
  @Test
  @Tag("AT-APPR-03")
  void aCrashAroundTheClaimCommitIsRecoveredWithTheSameAttempt() throws Exception {
    ApprovalService approvals = WORLD.approvals();
    Approved before = approved(approvals);
    String beforeAttempt = GrantClaims.firstAttemptId(before.refund().action().actionId());
    assertThat(crash(before.grant(), beforeAttempt, "BEFORE_COMMIT")).isEqualTo("OUTCOME CLAIMED");
    assertThat(
            WORLD.count(
                "select count(*) from fuzegate.execution_attempts where grant_id = ?",
                before.grant().grant().id().value()))
        .isZero();
    assertThat(claim(DbRole.EXECUTOR, before.grant(), EXECUTOR, beforeAttempt).outcome())
        .isEqualTo(Outcome.CLAIMED);

    Approved after = approved(approvals);
    String afterAttempt = GrantClaims.firstAttemptId(after.refund().action().actionId());
    assertThat(crash(after.grant(), afterAttempt, "AFTER_COMMIT")).isEqualTo("OUTCOME CLAIMED");
    assertThat(claim(DbRole.EXECUTOR, after.grant(), EXECUTOR, afterAttempt))
        .isEqualTo(new Claim(Outcome.REUSED, Optional.of(afterAttempt)));
    assertThat(claim(DbRole.EXECUTOR, after.grant(), EXECUTOR, "att-2-new").outcome())
        .isEqualTo(Outcome.GRANT_CONSUMED);
    assertThat(
            WORLD.count(
                "select count(*) from fuzegate.execution_attempts where grant_id = ?",
                after.grant().grant().id().value()))
        .isEqualTo(1);
  }

  /** Runs {@link ClaimChild} and kills it at the requested point; returns its claim outcome. */
  private static String crash(SignedGrant grant, String attempt, String point) throws Exception {
    ProcessBuilder builder =
        new ProcessBuilder(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-cp",
            System.getProperty("java.class.path"),
            ClaimChild.class.getName(),
            WORLD.db.jdbcUrl(WORLD.database),
            grant.grant().id().value(),
            grant.grant().payloadDigest().value(),
            EXECUTOR.value(),
            attempt,
            point);
    builder.environment().put("FG_P7_DB_PASSWORD", WORLD.db.password(DbRole.EXECUTOR));
    builder.redirectErrorStream(true);
    Process child = builder.start();
    String outcome = null;
    try (BufferedReader out =
        new BufferedReader(new InputStreamReader(child.getInputStream(), StandardCharsets.UTF_8))) {
      String line;
      while ((line = out.readLine()) != null) {
        if (line.startsWith("OUTCOME ")) {
          outcome = line;
        }
        if (line.equals("AT " + point)) {
          break;
        }
      }
      child.destroyForcibly();
      assertThat(child.waitFor(30, TimeUnit.SECONDS)).isTrue();
    }
    return outcome;
  }
}
