package dev.fuzegate.control;

import static dev.fuzegate.control.ControlWorld.INITIATOR;
import static dev.fuzegate.control.ControlWorld.TENANT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jwt.SignedJWT;
import dev.fuzegate.control.store.TokenConsumption;
import dev.fuzegate.identity.VerifiedToken;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.ServiceUnderTest;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.math.BigDecimal;
import java.net.http.HttpResponse;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * D-G3-01 slice A: shared single use of control-plane tokens (trusted-workflow and
 * broker-to-control service tokens) on real PostgreSQL, with separate control JVMs wherever
 * process-local state could hide a second acceptance (AT-CTC-01..13). Token replay cases send the
 * EXACT same token; workflow operation idempotency (a fresh token for the same key) is a separate
 * property (AT-WFI-*).
 *
 * <p>Result classes are kept apart: S safety, C client retry, F injected fault (local fixture only,
 * never target proof), A first-attempt availability (no retries). AT-CTC-02 was first run in its
 * red form against the pre-change code (the replay was accepted; evidence retained).
 */
class ControlTokenConsumptionIT {
  private static final String CONTROL = "fuzegate-control";
  private static final String WORKFLOW_TYPE = "fuzegate-workflow+jwt";
  private static final String SERVICE_TYPE = "fuzegate-service+jwt";

  private static WorkflowHarness h;
  private static ServiceUnderTest local;
  private static WorkflowHarness.Child a;
  private static WorkflowHarness.Child b;
  private static final String OBSERVER = "ctc_lock_observer";
  private static String observerPassword;

  @BeforeAll
  static void start() throws Exception {
    h = new WorkflowHarness("ctc");
    // TEST-ONLY observer on the disposable server: reads other sessions' activity, nothing else.
    observerPassword = UUID.randomUUID().toString();
    h.world.db.administer(
        "do $$ begin if not exists (select 1 from pg_roles where rolname = '"
            + OBSERVER
            + "') then create role "
            + OBSERVER
            + " login; end if; end $$");
    h.world.db.administer("alter role " + OBSERVER + " password '" + observerPassword + "'");
    h.world.db.administer("grant pg_read_all_stats to " + OBSERVER);
    h.world.db.administer("grant connect on database " + h.world.database + " to " + OBSERVER);
    local = h.inProcess();
    a = h.child();
    b = h.child();
    warm(a);
    warm(b);
  }

  @AfterAll
  static void stop() throws Exception {
    if (a != null) {
      a.close();
    }
    if (b != null) {
      b.close();
    }
    if (local != null) {
      local.close();
    }
    h.close();
  }

  /**
   * Fixture preparation only (not an asserted outcome): a fresh JVM's pool is created lazily, so a
   * first request can fail closed with 503 (see workflow-idempotency.md). Availability of first
   * attempts is measured separately, without retries, in AT-CTC-13.
   */
  private static void warm(WorkflowHarness.Child c) throws Exception {
    for (int attempt = 1; attempt <= 3; attempt++) {
      String body = h.body("ctc-warm-" + UUID.randomUUID(), INITIATOR, "order-A-1");
      HttpResponse<String> r = h.post(c.port(), WorkflowHarness.WF_A, TENANT, body);
      System.out.println("AT-CTC fixture warm-up port " + c.port() + ": " + r.statusCode());
      if (r.statusCode() == 200) {
        return;
      }
    }
    throw new IllegalStateException("control child never answered 200 during warm-up");
  }

  private static String jti(String token) throws Exception {
    return SignedJWT.parse(token).getJWTClaimsSet().getJWTID();
  }

  private static long rows(String tokenId) throws SQLException {
    return h.world.count(
        "select count(*) from fuzegate.consumed_tokens where token_id = ?", tokenId);
  }

  private static Instant dbNow() throws SQLException {
    BigDecimal seconds =
        (BigDecimal) h.world.single("select extract(epoch from clock_timestamp())");
    return Instant.ofEpochSecond(0, seconds.movePointRight(9).longValue());
  }

  /** Calls the consumption function directly as {@code role}; returns its answer. */
  private static String consumeAs(
      DbRole role,
      String issuer,
      String audience,
      String type,
      String tokenId,
      Instant iat,
      Instant nbf,
      Instant exp)
      throws SQLException {
    try (Connection c = h.world.connect(role);
        PreparedStatement s =
            c.prepareStatement("select fuzegate.consume_control_token(?, ?, ?, ?, ?, ?, ?)")) {
      s.setString(1, issuer);
      s.setString(2, audience);
      s.setString(3, type);
      s.setString(4, tokenId);
      s.setObject(5, iat == null ? null : iat.atOffset(ZoneOffset.UTC));
      s.setObject(6, nbf == null ? null : nbf.atOffset(ZoneOffset.UTC));
      s.setObject(7, exp == null ? null : exp.atOffset(ZoneOffset.UTC));
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getString(1);
      }
    }
  }

  private static String consume(String tokenId, Instant iat, Instant exp) throws SQLException {
    return consumeAs(
        DbRole.CONTROL, "https://direct.test", CONTROL, WORKFLOW_TYPE, tokenId, iat, iat, exp);
  }

  /** Inserts a consumption row directly as the table owner (fixture only). */
  private static void ownerRow(Connection c, String issuer, String tokenId, Instant exp)
      throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "insert into fuzegate.consumed_tokens (issuer, audience, token_id, token_type,"
                + " issued_at, not_before, expires_at, retain_until, consumed_at)"
                + " values (?, 'fuzegate-control', ?, 'fuzegate-workflow+jwt', ?, ?, ?, ?,"
                + " clock_timestamp())")) {
      s.setString(1, issuer);
      s.setString(2, tokenId);
      s.setObject(3, exp.minusSeconds(60).atOffset(ZoneOffset.UTC));
      s.setObject(4, exp.minusSeconds(60).atOffset(ZoneOffset.UTC));
      s.setObject(5, exp.atOffset(ZoneOffset.UTC));
      s.setObject(6, exp.plusSeconds(30).atOffset(ZoneOffset.UTC));
      s.executeUpdate();
    }
  }

  /**
   * Control-role backends currently blocked on a lock INSIDE a token consumption. Read through a
   * test-only observer role with {@code pg_read_all_stats}, so other waiters (for example a
   * scheduled purge) are never counted as consumptions.
   */
  private static long controlWaiters() throws SQLException {
    try (Connection c =
            java.sql.DriverManager.getConnection(
                h.world.db.jdbcUrl(h.world.database), OBSERVER, observerPassword);
        PreparedStatement s =
            c.prepareStatement(
                "select count(*) from pg_stat_activity where datname = current_database()"
                    + " and usename = 'fuzegate_control' and wait_event_type = 'Lock'"
                    + " and query like '%consume_control_token%'");
        ResultSet r = s.executeQuery()) {
      r.next();
      return r.getLong(1);
    }
  }

  private static boolean awaitWaiters(long expected, Duration timeout) throws Exception {
    Instant deadline = Instant.now().plus(timeout);
    while (Instant.now().isBefore(deadline)) {
      if (controlWaiters() >= expected) {
        return true;
      }
      TimeUnit.MILLISECONDS.sleep(20);
    }
    return false;
  }

  private static VerifiedToken token(String tokenId, Instant iat) {
    return new VerifiedToken(
        "https://direct.test",
        "wf-direct",
        CONTROL,
        tokenId,
        "k1",
        iat,
        iat.plusSeconds(60),
        Optional.of(iat),
        Map.of());
  }

  // ------------------------------------------------------------------------------------------
  // S: safety
  // ------------------------------------------------------------------------------------------

  @Test
  @Tag("AT-CTC-01")
  void distinctFreshTokensAreAcceptedAtEveryControlProcess() throws Exception {
    long before = h.tasks(TENANT);
    for (WorkflowHarness.Child c : new WorkflowHarness.Child[] {a, b}) {
      String body = h.body("ctc-01-" + c.port(), INITIATOR, "order-A-1");
      String token = WorkflowHarness.token(WorkflowHarness.WF_A, TENANT, body);
      HttpResponse<String> r = h.postWithToken(c.port(), token, body);
      assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
      assertThat(rows(jti(token))).isEqualTo(1);
      // Broker service token: consumed before the body is parsed, so a non-opening body is then
      // refused by the operation (400), after a recorded consumption.
      String opening = "{\"not\":\"an opening\"}";
      String brokerToken = WorkflowHarness.brokerToken(opening);
      HttpResponse<String> o = h.postApproval(c.port(), brokerToken, opening);
      assertThat(o.statusCode()).as(o.body()).isEqualTo(400);
      assertThat(rows(jti(brokerToken))).isEqualTo(1);
    }
    assertThat(h.tasks(TENANT)).isEqualTo(before + 2);
  }

  @Test
  @Tag("AT-CTC-02")
  void oneWorkflowTokenIsAcceptedOnceAcrossTwoControlProcesses() throws Exception {
    long before = h.tasks(TENANT);
    String body = h.body("ctc-red", INITIATOR, "order-A-1");
    String token = WorkflowHarness.token(WorkflowHarness.WF_A, TENANT, body);
    HttpResponse<String> first = h.postWithToken(a.port(), token, body);
    assertThat(first.statusCode()).as(first.body()).isEqualTo(200);
    HttpResponse<String> replay = h.postWithToken(b.port(), token, body);
    assertThat(replay.statusCode())
        .as("the exact same token replayed at a second control process: " + replay.body())
        .isEqualTo(401);
    assertThat(h.postWithToken(a.port(), token, body).statusCode()).isEqualTo(401);
    assertThat(rows(jti(token))).isEqualTo(1);
    assertThat(h.tasks(TENANT)).isEqualTo(before + 1);

    String opening = "{\"not\":\"an opening\"}";
    String brokerToken = WorkflowHarness.brokerToken(opening);
    assertThat(h.postApproval(a.port(), brokerToken, opening).statusCode()).isEqualTo(400);
    HttpResponse<String> brokerReplay = h.postApproval(b.port(), brokerToken, opening);
    assertThat(brokerReplay.statusCode()).as(brokerReplay.body()).isEqualTo(401);
    assertThat(rows(jti(brokerToken))).isEqualTo(1);
  }

  @Test
  @Tag("AT-CTC-03")
  void theSameTokenSentConcurrentlyToTwoProcessesIsAcceptedOnceWithObservedOverlap()
      throws Exception {
    long before = h.tasks(TENANT);
    String body = h.body("ctc-03", INITIATOR, "order-A-1");
    String token = WorkflowHarness.token(WorkflowHarness.WF_A, TENANT, body);
    List<CompletableFuture<HttpResponse<String>>> answers = new ArrayList<>();
    boolean overlapped;
    try (Connection owner = h.world.connect(DbRole.MIGRATOR)) {
      owner.setAutoCommit(false);
      try (Statement s = owner.createStatement()) {
        // Both consumptions must wait inside the database at the same time: proof of overlap.
        s.execute("lock table fuzegate.consumed_tokens in share mode");
      }
      for (WorkflowHarness.Child c : new WorkflowHarness.Child[] {a, b}) {
        answers.add(
            CompletableFuture.supplyAsync(
                () -> {
                  try {
                    return h.postWithToken(c.port(), token, body);
                  } catch (Exception e) {
                    throw new IllegalStateException(e);
                  }
                }));
      }
      overlapped = awaitWaiters(2, Duration.ofMillis(3_500));
      System.out.println("AT-CTC-03 control backends waiting together: " + controlWaiters());
      owner.rollback();
    }
    List<Integer> statuses = new ArrayList<>();
    for (CompletableFuture<HttpResponse<String>> f : answers) {
      statuses.add(f.get(60, TimeUnit.SECONDS).statusCode());
    }
    assertThat(overlapped).as("both consumptions observed waiting together").isTrue();
    assertThat(statuses).containsExactlyInAnyOrder(200, 401);
    assertThat(rows(jti(token))).isEqualTo(1);
    assertThat(h.tasks(TENANT)).isEqualTo(before + 1);
  }

  // ------------------------------------------------------------------------------------------
  // P: process restart
  // ------------------------------------------------------------------------------------------

  @Test
  @Tag("AT-CTC-04")
  void aTokenConsumedBeforeACrashIsRefusedByTheReplacementProcess() throws Exception {
    String body = h.body("ctc-04", INITIATOR, "order-A-1");
    String token = WorkflowHarness.token(WorkflowHarness.WF_A, TENANT, body);
    try (WorkflowHarness.Child c = h.child()) {
      warm(c);
      HttpResponse<String> r = h.postWithToken(c.port(), token, body);
      assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
      c.crash();
    }
    try (WorkflowHarness.Child d = h.child()) {
      warm(d);
      HttpResponse<String> replay = h.postWithToken(d.port(), token, body);
      assertThat(replay.statusCode()).as(replay.body()).isEqualTo(401);
    }
    assertThat(rows(jti(token))).isEqualTo(1);
  }

  // ------------------------------------------------------------------------------------------
  // C: client retries
  // ------------------------------------------------------------------------------------------

  @Test
  @Tag("AT-CTC-05")
  void aTokenStaysSpentWhenTheBusinessTransactionRollsBack() throws Exception {
    String workflow = "wf-ctc-rollback";
    h.world.workflow(TENANT, workflow, h.template);
    h.world.owner(
        "create function fuzegate.test_ctc_fail_review() returns trigger language plpgsql as $$"
            + " begin if new.reviewer_id = 'wf-ctc-rollback' then"
            + " raise exception 'injected failure'; end if; return new; end $$");
    h.world.owner(
        "create trigger test_ctc_fail_review before insert on fuzegate.task_reviews"
            + " for each row execute function fuzegate.test_ctc_fail_review()");
    long before = h.tasks(TENANT);
    String body = h.body("ctc-05", INITIATOR, "order-A-1");
    String token = WorkflowHarness.token(workflow, TENANT, body);
    HttpResponse<String> failed = h.postWithToken(local.port(), token, body);
    assertThat(failed.statusCode()).as(failed.body()).isGreaterThanOrEqualTo(500);
    assertThat(rows(jti(token))).as("consumption committed before the work").isEqualTo(1);
    assertThat(h.tasks(TENANT)).isEqualTo(before);
    assertThat(h.postWithToken(local.port(), token, body).statusCode()).isEqualTo(401);

    h.world.owner("drop trigger test_ctc_fail_review on fuzegate.task_reviews");
    assertThat(h.postWithToken(local.port(), token, body).statusCode())
        .as("the spent token stays spent after the fault is gone")
        .isEqualTo(401);
    HttpResponse<String> retry = h.post(local.port(), workflow, TENANT, body);
    assertThat(retry.statusCode()).as(retry.body()).isEqualTo(200);
    assertThat(retry.body()).contains("\"outcome\":\"CREATED\"");
    assertThat(h.tasks(TENANT)).isEqualTo(before + 1);
  }

  @Test
  @Tag("AT-CTC-06")
  void afterALostResponseTheSameTokenIsRefusedAndAFreshTokenGetsTheOriginalResult()
      throws Exception {
    String body = h.body("ctc-06", INITIATOR, "order-A-1");
    String token = WorkflowHarness.token(WorkflowHarness.WF_A, TENANT, body);
    HttpResponse<String> lost = h.postWithToken(local.port(), token, body); // response "lost"
    assertThat(lost.statusCode()).as(lost.body()).isEqualTo(200);
    long after = h.tasks(TENANT);
    assertThat(h.postWithToken(local.port(), token, body).statusCode()).isEqualTo(401);
    HttpResponse<String> retry = h.post(local.port(), WorkflowHarness.WF_A, TENANT, body);
    assertThat(retry.statusCode()).as(retry.body()).isEqualTo(200);
    assertThat(retry.body()).contains("\"outcome\":\"ALREADY_CREATED\"", "\"activated\":false");
    assertThat(h.tasks(TENANT)).isEqualTo(after);
  }

  @Test
  @Tag("AT-CTC-07")
  void anAmbiguousCommitDeniesTheRequestAndIsNeverReportedAsUnconsumed() throws Exception {
    DataSource control = h.world.dataSource(DbRole.CONTROL);
    Instant now = dbNow();

    // (a) The commit reaches the database, but its answer is lost.
    DataSource lostAnswer =
        (DataSource)
            Proxy.newProxyInstance(
                DataSource.class.getClassLoader(),
                new Class<?>[] {DataSource.class},
                (proxy, method, args) -> {
                  Object result = invoke(control, method, args);
                  if (!"getConnection".equals(method.getName())) {
                    return result;
                  }
                  Connection real = (Connection) result;
                  return Proxy.newProxyInstance(
                      Connection.class.getClassLoader(),
                      new Class<?>[] {Connection.class},
                      (p, m, as) -> {
                        Object r = invoke(real, m, as);
                        if ("commit".equals(m.getName())) {
                          throw new SQLException("connection lost after commit", "08006");
                        }
                        return r;
                      });
                });
    String committed = "ctc-07-a-" + UUID.randomUUID();
    assertThat(new TokenConsumption(lostAnswer).consume(token(committed, now), WORKFLOW_TYPE))
        .isEqualTo(TokenConsumption.Outcome.UNCERTAIN);
    assertThat(rows(committed)).as("it did commit; UNCERTAIN was the honest answer").isEqualTo(1);
    assertThat(new TokenConsumption(control).consume(token(committed, now), WORKFLOW_TYPE))
        .isEqualTo(TokenConsumption.Outcome.REPLAYED);

    // (b) The commit itself fails (a deferred check): still UNCERTAIN, never "unconsumed".
    h.world.owner(
        "create function fuzegate.test_ctc_fail_commit() returns trigger language plpgsql as $$"
            + " begin raise exception 'injected commit failure'; end $$");
    String rolledBack = "ctc-07-b-" + UUID.randomUUID();
    h.world.owner(
        "create constraint trigger test_ctc_fail_commit after insert on fuzegate.consumed_tokens"
            + " deferrable initially deferred for each row when (new.token_id = '"
            + rolledBack
            + "') execute function fuzegate.test_ctc_fail_commit()");
    assertThat(new TokenConsumption(control).consume(token(rolledBack, now), WORKFLOW_TYPE))
        .isEqualTo(TokenConsumption.Outcome.UNCERTAIN);
    assertThat(rows(rolledBack)).isZero();
    h.world.owner("drop trigger test_ctc_fail_commit on fuzegate.consumed_tokens");

    // (c) Through the route: 503 TOKEN_CONSUMPTION_UNCERTAIN, and no business work at all.
    long before = h.tasks(TENANT);
    String body = h.body("ctc-07", INITIATOR, "order-A-1");
    String httpToken = WorkflowHarness.token(WorkflowHarness.WF_A, TENANT, body);
    h.world.owner(
        "create constraint trigger test_ctc_fail_commit after insert on fuzegate.consumed_tokens"
            + " deferrable initially deferred for each row when (new.token_id = '"
            + jti(httpToken)
            + "') execute function fuzegate.test_ctc_fail_commit()");
    HttpResponse<String> uncertain = h.postWithToken(local.port(), httpToken, body);
    assertThat(uncertain.statusCode()).isEqualTo(503);
    assertThat(uncertain.body()).isEqualTo("{\"error\":\"TOKEN_CONSUMPTION_UNCERTAIN\"}");
    assertThat(h.tasks(TENANT)).isEqualTo(before);
    h.world.owner("drop trigger test_ctc_fail_commit on fuzegate.consumed_tokens");
    HttpResponse<String> retry = h.post(local.port(), WorkflowHarness.WF_A, TENANT, body);
    assertThat(retry.statusCode()).as(retry.body()).isEqualTo(200);
    assertThat(retry.body()).contains("\"outcome\":\"CREATED\"");
    assertThat(h.tasks(TENANT)).isEqualTo(before + 1);
  }

  private static Object invoke(Object target, java.lang.reflect.Method method, Object[] args)
      throws Throwable {
    try {
      return method.invoke(target, args);
    } catch (InvocationTargetException e) {
      throw e.getCause();
    }
  }

  // ------------------------------------------------------------------------------------------
  // F: injected faults (local fixtures only)
  // ------------------------------------------------------------------------------------------

  @Test
  @Tag("AT-CTC-08")
  void aStoreOutageOrAFailedInsertDeniesWithoutRecordingAndWithoutMemory() throws Exception {
    long before = h.tasks(TENANT);
    // (a) The store cannot be reached in time (lock held past the function's lock timeout).
    String body = h.body("ctc-08-a", INITIATOR, "order-A-1");
    String token = WorkflowHarness.token(WorkflowHarness.WF_A, TENANT, body);
    HttpResponse<String> unavailable;
    try (Connection owner = h.world.connect(DbRole.MIGRATOR)) {
      owner.setAutoCommit(false);
      try (Statement s = owner.createStatement()) {
        s.execute("lock table fuzegate.consumed_tokens in access exclusive mode");
      }
      unavailable = h.postWithToken(local.port(), token, body);
      owner.rollback();
    }
    assertThat(unavailable.statusCode()).isEqualTo(503);
    assertThat(unavailable.body()).isEqualTo("{\"error\":\"SERVICE_UNAVAILABLE\"}");
    assertThat(rows(jti(token))).isZero();
    assertThat(h.tasks(TENANT)).isEqualTo(before);
    // Nothing was consumed and nothing is remembered in memory: the same token is accepted once.
    assertThat(h.postWithToken(local.port(), token, body).statusCode()).isEqualTo(200);
    assertThat(h.postWithToken(local.port(), token, body).statusCode()).isEqualTo(401);

    // (b) Recording fails (an injected disk-full error): denied, never accepted unrecorded.
    String body2 = h.body("ctc-08-b", INITIATOR, "order-A-1");
    String token2 = WorkflowHarness.token(WorkflowHarness.WF_A, TENANT, body2);
    h.world.owner(
        "create function fuzegate.test_ctc_disk_full() returns trigger language plpgsql as $$"
            + " begin raise exception 'injected disk full' using errcode = '53100'; end $$");
    h.world.owner(
        "create trigger test_ctc_disk_full before insert on fuzegate.consumed_tokens"
            + " for each row when (new.token_id = '"
            + jti(token2)
            + "') execute function fuzegate.test_ctc_disk_full()");
    HttpResponse<String> full = h.postWithToken(local.port(), token2, body2);
    assertThat(full.statusCode()).isEqualTo(503);
    assertThat(rows(jti(token2))).isZero();
    assertThat(h.tasks(TENANT)).isEqualTo(before + 1);
    h.world.owner("drop trigger test_ctc_disk_full on fuzegate.consumed_tokens");
    assertThat(h.postWithToken(local.port(), token2, body2).statusCode()).isEqualTo(200);
    assertThat(h.tasks(TENANT)).isEqualTo(before + 2);
  }

  @Test
  @Tag("AT-CTC-09")
  void validityIsJudgedOnTheDatabaseClockWithExactBoundaries() throws Exception {
    Instant t = dbNow();
    // exp + skew already passed on the database clock (t >= exp + 30 s): refused.
    Instant exp = t.minusSeconds(31);
    assertThat(consume("ctc-09-expired-" + UUID.randomUUID(), exp.minusSeconds(60), exp))
        .isEqualTo("EXPIRED");
    // Still inside exp + skew: accepted.
    Instant late = t.minusSeconds(20);
    assertThat(consume("ctc-09-late-" + UUID.randomUUID(), late.minusSeconds(60), late))
        .isEqualTo("CONSUMED");
    // iat more than skew in the future: refused; within skew: accepted.
    Instant future = t.plusSeconds(40);
    assertThat(consume("ctc-09-future-" + UUID.randomUUID(), future, future.plusSeconds(60)))
        .isEqualTo("NOT_YET_VALID");
    Instant near = t.plusSeconds(20);
    assertThat(consume("ctc-09-near-" + UUID.randomUUID(), near, near.plusSeconds(60)))
        .isEqualTo("CONSUMED");
    // nbf more than skew in the future: refused.
    assertThat(
            consumeAs(
                DbRole.CONTROL,
                "https://direct.test",
                CONTROL,
                WORKFLOW_TYPE,
                "ctc-09-nbf-" + UUID.randomUUID(),
                t,
                t.plusSeconds(40),
                t.plusSeconds(60)))
        .isEqualTo("NOT_YET_VALID");
    // Lifetime: exactly 2 min accepted, above it refused; exp <= iat invalid.
    assertThat(consume("ctc-09-max-" + UUID.randomUUID(), t, t.plusSeconds(120)))
        .isEqualTo("CONSUMED");
    assertThat(consume("ctc-09-long-" + UUID.randomUUID(), t, t.plusSeconds(121)))
        .isEqualTo("LIFETIME_TOO_LONG");
    assertThat(consume("ctc-09-order-" + UUID.randomUUID(), t, t)).isEqualTo("INVALID");
    assertThat(consume(null, t, t.plusSeconds(60))).isEqualTo("INVALID");
    assertThat(consume("ctc-09-ctl-" + (char) 1, t, t.plusSeconds(60))).isEqualTo("INVALID");
    // Scope: the key is (issuer, audience, token id).
    String id = "ctc-09-scope-" + UUID.randomUUID();
    assertThat(consume(id, t, t.plusSeconds(60))).isEqualTo("CONSUMED");
    assertThat(consume(id, t, t.plusSeconds(60))).isEqualTo("REPLAYED");
    assertThat(
            consumeAs(
                DbRole.CONTROL,
                "https://other-issuer.test",
                CONTROL,
                SERVICE_TYPE,
                id,
                t,
                t,
                t.plusSeconds(60)))
        .isEqualTo("CONSUMED");
  }

  @Test
  @Tag("AT-CTC-10")
  void expiryIsRecheckedAfterALockWaitAndAfterTheInsert() throws Exception {
    // (a) A conflicting uncommitted row makes the insert wait; meanwhile the token expires on the
    // database clock; the conflicting row then disappears: the late insert must not be accepted.
    String id = "ctc-10-a-" + UUID.randomUUID();
    Instant t = dbNow();
    Instant exp = t.minusSeconds(28); // retain_until = t + 2 s
    try (Connection owner = h.world.connect(DbRole.MIGRATOR)) {
      owner.setAutoCommit(false);
      ownerRow(owner, "https://direct.test", id, exp);
      CompletableFuture<String> waiting =
          CompletableFuture.supplyAsync(
              () -> {
                try {
                  return consume(id, exp.minusSeconds(60), exp);
                } catch (SQLException e) {
                  throw new IllegalStateException(e);
                }
              });
      assertThat(awaitWaiters(1, Duration.ofSeconds(2))).as("consumption waits").isTrue();
      while (dbNow().isBefore(exp.plusSeconds(31))) {
        TimeUnit.MILLISECONDS.sleep(50);
      }
      owner.rollback();
      assertThat(waiting.get(30, TimeUnit.SECONDS)).isEqualTo("EXPIRED");
    }
    assertThat(rows(id)).isZero();

    // (b) The conflicting row commits instead: the waiting consumption is a replay.
    String id2 = "ctc-10-b-" + UUID.randomUUID();
    Instant t2 = dbNow();
    try (Connection owner = h.world.connect(DbRole.MIGRATOR)) {
      owner.setAutoCommit(false);
      ownerRow(owner, "https://direct.test", id2, t2.plusSeconds(60));
      CompletableFuture<String> waiting =
          CompletableFuture.supplyAsync(
              () -> {
                try {
                  return consume(id2, t2, t2.plusSeconds(60));
                } catch (SQLException e) {
                  throw new IllegalStateException(e);
                }
              });
      assertThat(awaitWaiters(1, Duration.ofSeconds(2))).as("consumption waits").isTrue();
      owner.commit();
      assertThat(waiting.get(30, TimeUnit.SECONDS)).isEqualTo("REPLAYED");
    }
    assertThat(rows(id2)).isEqualTo(1);
  }

  @Test
  @Tag("AT-CTC-11")
  void purgeDeletesOnlySafelyExpiredRowsInBoundedBatches() throws Exception {
    String issuer = "https://purge-" + UUID.randomUUID() + ".test";
    Instant t = dbNow();
    List<String> old = List.of("old-1", "old-2", "old-3");
    try (Connection owner = h.world.connect(DbRole.MIGRATOR)) {
      for (String id : old) {
        ownerRow(owner, issuer, id, t.minusSeconds(360)); // retain_until = t - 5 min 30 s
      }
      ownerRow(owner, issuer, "margin", t.minusSeconds(240)); // expired, inside the margin
      ownerRow(owner, issuer, "live", t.plusSeconds(60)); // unexpired
    }
    long[] purged = new long[2];
    try (Connection control = h.world.connect(DbRole.CONTROL);
        Statement s = control.createStatement()) {
      try (ResultSet r = s.executeQuery("select fuzegate.purge_control_tokens(1)")) {
        r.next();
        purged[0] = r.getLong(1);
      }
      assertThat(purged[0]).isEqualTo(1);
      assertThat(
              h.world.count(
                  "select count(*) from fuzegate.consumed_tokens where issuer = ? and token_id"
                      + " like 'old-%'",
                  issuer))
          .isEqualTo(2);
      try (ResultSet r = s.executeQuery("select fuzegate.purge_control_tokens(10000)")) {
        r.next();
        purged[1] = r.getLong(1);
      }
      assertThatThrownBy(() -> s.executeQuery("select fuzegate.purge_control_tokens(0)"))
          .isInstanceOf(SQLException.class);
      assertThatThrownBy(() -> s.executeQuery("select fuzegate.purge_control_tokens(10001)"))
          .isInstanceOf(SQLException.class);
    }
    assertThat(purged[1]).isGreaterThanOrEqualTo(2);
    assertThat(
            h.world.count("select count(*) from fuzegate.consumed_tokens where issuer = ?", issuer))
        .as("the row inside the margin and the unexpired row are kept")
        .isEqualTo(2);
    // A purged token can never be accepted again: it is expired on the database clock.
    Instant exp = t.minusSeconds(360);
    assertThat(
            consumeAs(
                DbRole.CONTROL,
                issuer,
                CONTROL,
                WORKFLOW_TYPE,
                "old-1",
                exp.minusSeconds(60),
                exp.minusSeconds(60),
                exp))
        .isEqualTo("EXPIRED");
    assertThat(
            h.world.count(
                "select count(*) from fuzegate.consumed_tokens where issuer = ? and token_id"
                    + " = 'old-1'",
                issuer))
        .isZero();
    // Rows never change.
    assertThatThrownBy(
            () ->
                h.world.owner(
                    "update fuzegate.consumed_tokens set consumed_at = clock_timestamp()"
                        + " where issuer = ?",
                    issuer))
        .isInstanceOf(SQLException.class);
  }

  @Test
  @Tag("AT-CTC-12")
  void onlyTheControlRoleMayConsumeAndOnlyItsOwnAudienceAndTypes() throws Exception {
    Instant t = dbNow();
    for (DbRole role :
        List.of(
            DbRole.BROKER,
            DbRole.EXECUTOR,
            DbRole.SUPERVISOR,
            DbRole.EVIDENCE,
            DbRole.PRIVACY,
            DbRole.TENANT_PROVISIONER,
            DbRole.TENANT_ATTESTOR)) {
      assertThatThrownBy(
              () ->
                  consumeAs(
                      role,
                      "https://direct.test",
                      CONTROL,
                      WORKFLOW_TYPE,
                      "ctc-12-" + role + "-" + UUID.randomUUID(),
                      t,
                      t,
                      t.plusSeconds(60)))
          .as(role.roleName())
          .isInstanceOf(SQLException.class)
          .satisfies(e -> assertThat(((SQLException) e).getSQLState()).isEqualTo("42501"));
      try (Connection c = h.world.connect(role);
          Statement s = c.createStatement()) {
        assertThatThrownBy(() -> s.executeQuery("select fuzegate.purge_control_tokens(1)"))
            .satisfies(e -> assertThat(((SQLException) e).getSQLState()).isEqualTo("42501"));
      }
    }
    try (Connection c = h.world.connect(DbRole.CONTROL);
        Statement s = c.createStatement()) {
      for (String sql :
          List.of(
              "select count(*) from fuzegate.consumed_tokens",
              "delete from fuzegate.consumed_tokens",
              "update fuzegate.consumed_tokens set consumed_at = now()",
              "insert into fuzegate.consumed_tokens (issuer, audience, token_id, token_type,"
                  + " issued_at, expires_at, retain_until, consumed_at) values ('i',"
                  + " 'fuzegate-control', 'x', 'fuzegate-workflow+jwt', now(),"
                  + " now() + interval '1 minute', now() + interval '90 seconds', now())")) {
        assertThatThrownBy(() -> s.execute(sql))
            .as(sql)
            .satisfies(e -> assertThat(((SQLException) e).getSQLState()).isEqualTo("42501"));
      }
    }
    // The control role cannot spend another boundary's tokens or types.
    assertThat(
            consumeAs(
                DbRole.CONTROL,
                "https://direct.test",
                "fuzegate-executor",
                "fuzegate-service+jwt",
                "ctc-12-aud-" + UUID.randomUUID(),
                t,
                t,
                t.plusSeconds(60)))
        .isEqualTo("WRONG_AUDIENCE");
    assertThat(
            consumeAs(
                DbRole.CONTROL,
                "https://direct.test",
                CONTROL,
                "fuzegate-operator+jwt",
                "ctc-12-type-" + UUID.randomUUID(),
                t,
                t,
                t.plusSeconds(60)))
        .isEqualTo("WRONG_TYPE");
    // Definer functions with a fixed search path, owned by the migration role, no PUBLIC execute.
    for (List<Object> row :
        h.world.query(
            "select p.proname, p.prosecdef, array_to_string(p.proconfig, ';'),"
                + " pg_get_userbyid(p.proowner), coalesce(array_to_string(p.proacl, ';'), '')"
                + " from pg_proc p join pg_namespace n on n.oid = p.pronamespace"
                + " where n.nspname = 'fuzegate'"
                + " and p.proname in ('consume_control_token', 'purge_control_tokens')")) {
      assertThat(row.get(1)).as("security definer: " + row.get(0)).isEqualTo(true);
      assertThat((String) row.get(2)).contains("search_path=pg_catalog, pg_temp");
      assertThat(row.get(3)).isEqualTo("fuzegate_migrator");
      String acl = (String) row.get(4);
      assertThat(acl).contains("fuzegate_control=X/fuzegate_migrator");
      for (String entry : acl.split(";", -1)) {
        assertThat(entry).as("no PUBLIC entry").doesNotStartWith("=");
        assertThat(entry)
            .as("only the owner and the control role")
            .matches("(fuzegate_control|fuzegate_migrator)=X\\*?/fuzegate_migrator");
      }
    }
  }

  // ------------------------------------------------------------------------------------------
  // A: first-attempt availability (no retries; reported separately from safety)
  // ------------------------------------------------------------------------------------------

  @Test
  @Tag("AT-CTC-13")
  void coldControlProcessesAnswerTheirFirstConcurrentRequestsWithoutRetries() throws Exception {
    try (WorkflowHarness.Child e = h.child();
        WorkflowHarness.Child f = h.child()) {
      List<CompletableFuture<HttpResponse<String>>> answers = new ArrayList<>();
      for (WorkflowHarness.Child c : new WorkflowHarness.Child[] {e, f}) {
        String body = h.body("ctc-13-" + c.port(), INITIATOR, "order-A-1");
        answers.add(
            CompletableFuture.supplyAsync(
                () -> {
                  try {
                    return h.post(c.port(), WorkflowHarness.WF_A, TENANT, body);
                  } catch (Exception x) {
                    throw new IllegalStateException(x);
                  }
                }));
      }
      List<Integer> statuses = new ArrayList<>();
      for (CompletableFuture<HttpResponse<String>> answer : answers) {
        statuses.add(answer.get(60, TimeUnit.SECONDS).statusCode());
      }
      System.out.println("AT-CTC-13 first-attempt statuses (no retries): " + statuses);
      assertThat(statuses).as("first attempts, no retries").containsOnly(200);
    }
  }
}
