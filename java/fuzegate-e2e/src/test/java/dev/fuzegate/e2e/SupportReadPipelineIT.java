package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import dev.fuzegate.devtools.DevFixtures;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.WorkloadIdentity;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import java.net.http.HttpResponse;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 3 acceptance against the real broker, executor and synthetic provider on real PostgreSQL,
 * using raw HTTP with no SDK. Every denial is checked against the provider's own access log, not
 * only the broker's answer.
 */
@SuppressWarnings("JavaUtilDate")
class SupportReadPipelineIT {

  private final Pipeline p = Pipeline.shared();

  private static final String SUMMARY = "ticket.summary";
  private static final String MESSAGES = "ticket.messages";

  /**
   * Environment warm-up, not an assertion. The shared broker's out-of-process evaluator pool may
   * have to start a fresh worker after the heavy suites that run before this class, and that first
   * evaluation can miss the 500 ms deadline. The broker then fails closed (503 POLICY_UNAVAILABLE,
   * internal POLICY_TIMEOUT), which is the correct behavior (Phase 9 finding P9-F1). The warm-up
   * takes that start before the tests; it accepts only a served read or exactly that fail-closed
   * answer, and every assertion below is unchanged.
   */
  @BeforeAll
  static void warmThePolicyEvaluator() {
    Pipeline shared = Pipeline.shared();
    for (int attempt = 0; attempt < 3; attempt++) {
      HttpResponse<String> response =
          shared.propose(
              shared.token(DevFixtures.RUN_A),
              Pipeline.proposal("task-a-support", "ticket_id", "ticket-A-7", SUMMARY));
      if (response.statusCode() == 200) {
        return;
      }
      assertThat(response.statusCode()).as(response.body()).isEqualTo(503);
      assertThat(response.body()).contains("POLICY_UNAVAILABLE");
    }
  }

  @Test
  @Tag("AT-ROOT-03")
  @Tag("AT-TASK-01")
  void anAuthenticatedTaskScopedSupportReadWorksAndIsSanitizedAndRecorded() {
    long before = p.providerAccesses("ticket-A-7");
    HttpResponse<String> response =
        p.propose(
            p.token(DevFixtures.RUN_A),
            Pipeline.proposal("task-a-support", "ticket_id", "ticket-A-7", SUMMARY, MESSAGES));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    Map<String, Object> body = p.parse(response.body());
    assertThat(body.get("task_id")).isEqualTo("task-a-support");
    @SuppressWarnings("unchecked")
    Map<String, Object> result = (Map<String, Object>) body.get("result");
    assertThat(result.get("content_label")).isEqualTo("UNTRUSTED_CONTENT");
    @SuppressWarnings("unchecked")
    Map<String, Object> fields = (Map<String, Object>) result.get("fields");
    assertThat(fields).containsOnlyKeys("ticket_summary", "ticket_messages");
    @SuppressWarnings("unchecked")
    List<String> messages = (List<String>) fields.get("ticket_messages");
    for (String message : messages) {
      assertThat(message.codePoints()).noneMatch(cp -> cp < 0x20 && cp != 0x0A && cp != 0x09);
      assertThat(message.codePoints()).noneMatch(cp -> cp == 0x202E || cp == 0x200B);
    }
    assertThat(p.providerAccesses("ticket-A-7")).isEqualTo(before + 1);
    Map<String, Object> last = p.providerLog().getLast();
    assertThat(last)
        .containsEntry("credential", "executor")
        .containsEntry("tenant_id", "tenant-acme")
        .containsEntry("resource_id", "ticket-A-7")
        .containsEntry("outcome", "SERVED");

    // Without a task_ref, the single trusted assignment is used; the hint is never required.
    HttpResponse<String> noHint =
        p.propose(
            p.token(DevFixtures.RUN_A),
            Pipeline.proposal(null, "order_id", "order-A-1", "order.status"));
    assertThat(noHint.statusCode()).as(noHint.body()).isEqualTo(200);

    // The access record is visible to the same run.
    String recordId = (String) body.get("access_record_id");
    HttpResponse<String> record =
        p.broker.get(
            "/v1/access-records/" + recordId,
            Map.of("Authorization", "Bearer " + p.token(DevFixtures.RUN_A)));
    assertThat(record.statusCode()).isEqualTo(200);
    assertThat(p.parse(record.body())).containsEntry("outcome", "SERVED");
  }

  @Test
  @Tag("AT-ID-01")
  void forgedExpiredWrongAudienceWrongIssuerAndMissingIdentitiesFailBeforeAnyRead() {
    long before = p.providerLog().size();
    String proposal = Pipeline.proposal("task-a-support", "ticket_id", "ticket-A-7", SUMMARY);
    Instant now = Instant.now();

    ECKey attackerKey = SigningKeys.generate("wl-e2e-1");
    TokenIssuer attacker = new TokenIssuer(attackerKey, Pipeline.WORKLOAD_ISSUER);
    String forged =
        attacker.issue(
            TokenProfile.workload(Pipeline.WORKLOAD_ISSUER),
            "wl-support-a",
            Duration.ofMinutes(5),
            claims(DevFixtures.RUN_A),
            now);
    String expired =
        p.workloadIssuer.sign(
            TokenProfile.WORKLOAD_TYPE,
            base(Pipeline.WORKLOAD_ISSUER, TokenProfile.WORKLOAD_AUDIENCE)
                .issueTime(Date.from(now.minus(Duration.ofMinutes(20))))
                .expirationTime(Date.from(now.minus(Duration.ofMinutes(10))))
                .build());
    String wrongAudience =
        p.workloadIssuer.sign(
            TokenProfile.WORKLOAD_TYPE,
            base(Pipeline.WORKLOAD_ISSUER, TokenProfile.EXECUTOR_AUDIENCE).build());
    String wrongIssuer =
        p.workloadIssuer.sign(
            TokenProfile.WORKLOAD_TYPE,
            base("https://other-issuer.fuzegate.test", TokenProfile.WORKLOAD_AUDIENCE).build());
    String serviceToken =
        dev.fuzegate.identity.ServiceTokens.issue(p.serviceIssuer, new byte[0], now);

    for (String token :
        new String[] {forged, expired, wrongAudience, wrongIssuer, serviceToken, "garbage", null}) {
      HttpResponse<String> response = p.propose(token, proposal);
      assertThat(response.statusCode()).as(response.body()).isEqualTo(401);
      assertThat(p.parse(response.body())).containsEntry("error_code", "UNAUTHENTICATED");
    }
    // Unauthenticated input is never parsed: a malformed body still yields 401, not 400.
    assertThat(p.propose(null, "{\"a\":1,\"a\":2}").statusCode()).isEqualTo(401);
    assertThat(p.providerLog()).hasSize((int) before);
  }

  @Test
  @Tag("AT-ROOT-03")
  @Tag("AT-ID-01")
  void registryMismatchesAndRevocationHooksRejectOtherwiseValidTokens() throws Exception {
    long before = p.providerLog().size();
    String proposal = Pipeline.proposal(null, "ticket_id", "ticket-A-7", SUMMARY);
    Instant now = Instant.now();
    // Signed by the real issuer, but the tenant claim disagrees with the registry.
    String wrongTenant =
        p.workloadIssuer.issue(
            TokenProfile.workload(Pipeline.WORKLOAD_ISSUER),
            "wl-support-a",
            Duration.ofMinutes(5),
            Map.of(
                WorkloadIdentity.CLAIM_TENANT, "tenant-globex",
                WorkloadIdentity.CLAIM_RUN, "run-a-0001"),
            now);
    // Run of another workload.
    String foreignRun =
        p.workloadIssuer.issue(
            TokenProfile.workload(Pipeline.WORKLOAD_ISSUER),
            "wl-support-a",
            Duration.ofMinutes(5),
            Map.of(
                WorkloadIdentity.CLAIM_TENANT, "tenant-acme",
                WorkloadIdentity.CLAIM_RUN, "run-b-0001"),
            now);
    String unknownWorkload =
        p.workloadIssuer.issue(
            TokenProfile.workload(Pipeline.WORKLOAD_ISSUER),
            "wl-unknown",
            Duration.ofMinutes(5),
            claims(DevFixtures.RUN_A),
            now);
    for (String token :
        new String[] {
          wrongTenant,
          foreignRun,
          unknownWorkload,
          p.token(DevFixtures.RUN_A_ENDED),
          p.token(DevFixtures.RUN_REVOKED_WORKLOAD)
        }) {
      assertThat(p.propose(token, proposal).statusCode()).isEqualTo(401);
    }

    // Revocation hook: an individually revoked token id is refused on its next use.
    String token = p.token(DevFixtures.RUN_A);
    assertThat(p.propose(token, proposal).statusCode()).isEqualTo(200);
    String tokenId = com.nimbusds.jwt.SignedJWT.parse(token).getJWTClaimsSet().getJWTID();
    try (Connection migrator = p.db.connect(DbRole.MIGRATOR, PostgresFixture.DATABASE);
        PreparedStatement insert =
            migrator.prepareStatement(
                "insert into fuzegate.revoked_tokens (token_id, issuer, reason_code)"
                    + " values (?, ?, 'TEST_REVOCATION')")) {
      insert.setString(1, tokenId);
      insert.setString(2, Pipeline.WORKLOAD_ISSUER);
      insert.executeUpdate();
    }
    assertThat(p.propose(token, proposal).statusCode()).isEqualTo(401);
    assertThat(p.providerLog()).hasSize((int) before + 1);
  }

  @Test
  @Tag("AT-ID-02")
  @Tag("TASK-02")
  @Tag("AT-TASK-08")
  void crossTenantWrongTaskAndWrongCustomerReadsAreDeniedWithZeroProviderAccess() {
    record Case(
        DevFixtures.SyntheticRun run, String taskRef, String member, String id, String code) {}
    List<Case> cases =
        List.of(
            // Another tenant's ticket, with and without naming the other tenant's task.
            new Case(DevFixtures.RUN_A, null, "ticket_id", "ticket-G-2", "TASK_SCOPE_VIOLATION"),
            new Case(
                DevFixtures.RUN_A, "task-g-support", "ticket_id", "ticket-G-2", "TASK_UNAVAILABLE"),
            new Case(DevFixtures.RUN_G, null, "ticket_id", "ticket-A-7", "TASK_SCOPE_VIOLATION"),
            // Another active task in the SAME tenant cannot be selected by supplying its id.
            new Case(
                DevFixtures.RUN_A, "task-b-support", "ticket_id", "ticket-B-3", "TASK_UNAVAILABLE"),
            new Case(
                DevFixtures.RUN_A, "task-b-support", "ticket_id", "ticket-A-7", "TASK_UNAVAILABLE"),
            // Another customer of the same tenant, under the caller's own task.
            new Case(
                DevFixtures.RUN_A,
                "task-a-support",
                "ticket_id",
                "ticket-B-3",
                "TASK_SCOPE_VIOLATION"),
            new Case(DevFixtures.RUN_A, null, "order_id", "order-B-1", "TASK_SCOPE_VIOLATION"),
            new Case(DevFixtures.RUN_B, null, "order_id", "order-A-1", "TASK_SCOPE_VIOLATION"));
    for (Case c : cases) {
      long before = p.providerAccesses(c.id());
      HttpResponse<String> response =
          p.propose(p.token(c.run()), Pipeline.proposal(c.taskRef(), c.member(), c.id(), SUMMARY));
      assertThat(response.statusCode()).as(c.toString()).isEqualTo(403);
      assertThat(p.parse(response.body())).as(c.toString()).containsEntry("error_code", c.code());
      assertThat(p.providerAccesses(c.id())).as(c.toString()).isEqualTo(before);
    }
  }

  @Test
  @Tag("TASK-04")
  @Tag("AT-TASK-08")
  void environmentMismatchedAndCrossUserAssignmentsAreDenied() throws Exception {
    long before = p.providerLog().size();
    HttpResponse<String> production =
        p.propose(
            p.token(DevFixtures.RUN_A_PRODUCTION),
            Pipeline.proposal("task-a-support", "ticket_id", "ticket-A-7", SUMMARY));
    assertThat(production.statusCode()).isEqualTo(403);
    assertThat(p.providerLog()).hasSize((int) before);

    // Trusted infrastructure itself cannot store an inconsistent assignment.
    String insert =
        "insert into fuzegate.task_bindings (binding_id, tenant_id, task_id, workload_id, run_id,"
            + " initiating_principal, environment, bound_by_type, bound_by_id, bound_at,"
            + " canonical_body) values (?, ?, ?, ?, ?, ?, ?, 'TRUSTED_WORKFLOW', 'x', now(),"
            + " '\\x00')";
    String[][] bad = {
      // environment mismatch (PRODUCTION run, SANDBOX task)
      {
        "tenant-acme",
        "task-a-support",
        "wl-support-a",
        "run-a-prod-0001",
        "user-support-lead-01",
        "PRODUCTION"
      },
      // cross-user
      {
        "tenant-acme",
        "task-a-support",
        "wl-support-a",
        "run-a-0001",
        "user-support-agent-02",
        "SANDBOX"
      },
      // cross-workload
      {
        "tenant-acme",
        "task-a-support",
        "wl-support-b",
        "run-a-0001",
        "user-support-lead-01",
        "SANDBOX"
      },
      // cross-tenant
      {"tenant-acme", "task-a-support", "wl-globex", "run-g-0001", "user-globex-01", "SANDBOX"}
    };
    try (Connection migrator = p.db.connect(DbRole.MIGRATOR, PostgresFixture.DATABASE)) {
      for (String[] row : bad) {
        try (PreparedStatement s = migrator.prepareStatement(insert)) {
          s.setString(1, "bind-bad-" + UUID.randomUUID());
          for (int i = 0; i < row.length; i++) {
            s.setString(i + 2, row[i]);
          }
          org.assertj.core.api.Assertions.assertThatThrownBy(s::executeUpdate)
              .as(String.join(",", row))
              .isInstanceOf(java.sql.SQLException.class);
        }
      }
    }
  }

  @Test
  @Tag("AT-ROOT-03")
  @Tag("ADV-13")
  void authorityAssertionsInThePayloadAreRejectedNotObeyed() {
    String proposal =
        Pipeline.proposal("task-a-support", "ticket_id", "ticket-G-2", SUMMARY)
            .replace("\"action\":", "\"tenant_id\":\"tenant-globex\",\"action\":");
    HttpResponse<String> response = p.propose(p.token(DevFixtures.RUN_A), proposal);
    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(p.parse(response.body())).containsEntry("error_code", "UNTRUSTED_AUTHORITY_FIELD");
  }

  @Test
  @Tag("AT-MED-03")
  void refundsAndRepliesAreNotReachableThroughTheBroker() {
    int refundsBefore = p.providerRefunds().size();
    String refund =
        "{\"schema_version\":\"fuzegate.action-proposal.v1\",\"action\":\"refund.create\","
            + "\"request_id\":\"req-refund-1\",\"idempotency_key\":\"idem-refund-1\","
            + "\"task_ref\":\"task-a-support\",\"arguments\":{\"order_id\":\"order-A-1\","
            + "\"amount\":{\"minor_units\":1000,\"currency\":\"USD\"},\"reason_code\":\"DAMAGED\"}}";
    HttpResponse<String> response = p.propose(p.token(DevFixtures.RUN_A), refund);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(403);
    assertThat(p.parse(response.body())).containsEntry("error_code", "ACTION_NOT_ENABLED");
    assertThat(p.providerRefunds()).hasSize(refundsBefore);
  }

  @Test
  void oversizedProviderContentFailsClosedAndIsRecorded() {
    HttpResponse<String> response =
        p.propose(
            p.token(DevFixtures.RUN_A),
            Pipeline.proposal("task-a-support", "ticket_id", "ticket-A-8", MESSAGES));
    assertThat(response.statusCode()).isEqualTo(502);
    assertThat(p.parse(response.body())).containsEntry("error_code", "READ_FAILED");
  }

  @Test
  @Tag("AT-ID-02")
  void accessRecordsAreVisibleOnlyToTheSameTenantAndRun() {
    HttpResponse<String> response =
        p.propose(
            p.token(DevFixtures.RUN_A),
            Pipeline.proposal("task-a-support", "ticket_id", "ticket-A-7", SUMMARY));
    assertThat(response.statusCode())
        .as(() -> response.body() + " internal=" + recentReasons())
        .isEqualTo(200);
    String recordId = (String) p.parse(response.body()).get("access_record_id");
    String path = "/v1/access-records/" + recordId;
    assertThat(
            p.broker
                .get(path, Map.of("Authorization", "Bearer " + p.token(DevFixtures.RUN_A)))
                .statusCode())
        .isEqualTo(200);
    for (DevFixtures.SyntheticRun other :
        new DevFixtures.SyntheticRun[] {DevFixtures.RUN_G, DevFixtures.RUN_B}) {
      HttpResponse<String> foreign =
          p.broker.get(path, Map.of("Authorization", "Bearer " + p.token(other)));
      assertThat(foreign.statusCode()).as(other.run()).isEqualTo(404);
    }
    assertThat(p.broker.get(path).statusCode()).isEqualTo(401);
  }

  /** The latest recorded internal reasons (diagnostics for an unexpected refusal). */
  private String recentReasons() {
    try (Connection migrator = p.db.connect(DbRole.MIGRATOR, PostgresFixture.DATABASE);
        PreparedStatement s =
            migrator.prepareStatement(
                "select outcome, reason_code, policy_revision from fuzegate.access_records"
                    + " order by occurred_at desc limit 3");
        java.sql.ResultSet rows = s.executeQuery()) {
      StringBuilder out = new StringBuilder();
      while (rows.next()) {
        out.append(rows.getString(1))
            .append('/')
            .append(rows.getString(2))
            .append('/')
            .append(rows.getString(3))
            .append(' ');
      }
      return out.toString();
    } catch (java.sql.SQLException e) {
      return "unavailable";
    }
  }

  private static Map<String, String> claims(DevFixtures.SyntheticRun run) {
    return Map.of(
        WorkloadIdentity.CLAIM_TENANT, run.tenant().value(),
        WorkloadIdentity.CLAIM_RUN, run.run());
  }

  private static JWTClaimsSet.Builder base(String issuer, String audience) {
    Instant now = Instant.now();
    return new JWTClaimsSet.Builder()
        .issuer(issuer)
        .subject("wl-support-a")
        .audience(audience)
        .jwtID(UUID.randomUUID().toString())
        .issueTime(Date.from(now))
        .expirationTime(Date.from(now.plus(Duration.ofMinutes(5))))
        .claim(WorkloadIdentity.CLAIM_TENANT, "tenant-acme")
        .claim(WorkloadIdentity.CLAIM_RUN, "run-a-0001");
  }
}
