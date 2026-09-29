package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.devtools.DevFixtures;
import dev.fuzegate.policy.bundle.BundlePolicy;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.bundle.PolicyEffect;
import dev.fuzegate.policy.bundle.SignedPolicyBundle;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.ServiceUnderTest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 4 on the real read path: real broker, out-of-process Cedar evaluators, executor, synthetic
 * provider and PostgreSQL, driven by raw HTTP. Each scenario uses its own migrated database so its
 * policy activation ledger is independent. Every denial is checked against the provider's own
 * access log and the broker's access records, not only the HTTP answer.
 */
class PolicyEnforcementIT {

  private static final Pattern REQUEST_ID = Pattern.compile("\"request_id\":\"(req-[0-9a-f-]+)\"");

  private final Pipeline p = Pipeline.shared();

  private String database(String name) throws SQLException {
    String db = p.db.migratedDatabase(name);
    try (Connection migrator = p.db.connect(DbRole.MIGRATOR, db)) {
      DevFixtures.provision(migrator, Instant.now());
    }
    p.leaseFixture(db);
    return db;
  }

  private static String ticket(String taskRef, String ticketId) {
    return Pipeline.proposal(taskRef, "ticket_id", ticketId, "ticket.summary");
  }

  private static String order(String orderId) {
    return Pipeline.proposal(null, "order_id", orderId, "order.status");
  }

  private static String requestId(String proposal) {
    Matcher m = REQUEST_ID.matcher(proposal);
    assertThat(m.find()).isTrue();
    return m.group(1);
  }

  /** The broker's own record of a request: reason, bundle digest, revision. */
  private Map<String, Object> record(String database, String requestId) throws SQLException {
    try (Connection c = p.db.connect(DbRole.MIGRATOR, database);
        PreparedStatement s =
            c.prepareStatement(
                "select outcome, reason_code, policy_bundle_digest, policy_revision"
                    + " from fuzegate.access_records where request_id = ?")) {
      s.setString(1, requestId);
      try (ResultSet rows = s.executeQuery()) {
        assertThat(rows.next()).as("access record for " + requestId).isTrue();
        Map<String, Object> row = new HashMap<>();
        row.put("outcome", rows.getString(1));
        row.put("reason_code", rows.getString(2));
        row.put("policy_bundle_digest", rows.getString(3));
        row.put("policy_revision", rows.getObject(4));
        return row;
      }
    }
  }

  private List<Long> ledger(String database) throws SQLException {
    List<Long> revisions = new ArrayList<>();
    try (Connection c = p.db.connect(DbRole.MIGRATOR, database);
        PreparedStatement s =
            c.prepareStatement(
                "select revision from fuzegate.policy_activations"
                    + " where tenant_id = 'tenant-acme' order by revision");
        ResultSet rows = s.executeQuery()) {
      while (rows.next()) {
        revisions.add(rows.getLong(1));
      }
    }
    return revisions;
  }

  private static void exec(Connection c, String sql, String... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setString(i + 1, args[i]);
      }
      s.executeUpdate();
    }
  }

  private static void await(Supplier<Boolean> condition) throws InterruptedException {
    Instant deadline = Instant.now().plus(Duration.ofSeconds(30));
    while (!condition.get()) {
      assertThat(Instant.now()).as("condition not reached in time").isBefore(deadline);
      Thread.sleep(250);
    }
  }

  private static PolicyBundle acme(long revision) {
    return PilotBaseline.bundle(
        DevFixtures.ACME, Environment.SANDBOX, revision, Instant.now(), Duration.ofDays(7));
  }

  /**
   * A later revision with other policies but the same validity window as {@code base}: a narrowing
   * change must not extend validity (otherwise it is classified as an expansion).
   */
  private static PolicyBundle next(PolicyBundle base, long revision, List<BundlePolicy> policies) {
    return new PolicyBundle(
        base.bundleId() + "-r" + revision,
        base.tenant(),
        base.environment(),
        revision,
        base.schemaDigest(),
        base.issuedAt(),
        base.notBefore(),
        base.expiresAt(),
        policies,
        PilotBaseline.OBLIGATIONS);
  }

  private SignedPolicyBundle authorOnly(PolicyBundle bundle) {
    return new SignedPolicyBundle(bundle, List.of(p.policy.reviewed(bundle).signatures().get(0)));
  }

  @Test
  @Tag("FS-01")
  @Tag("AT-ROOT-02")
  void withoutAVerifiedActiveBundleEveryReadIsDeniedBeforeAnyProviderAccess() throws Exception {
    String db = database("fuzegate_policy_none");
    PolicyBundle baseline = acme(1);
    // Tampered after signing: a policy id is altered but the signatures are kept.
    String tampered =
        new String(p.policy.reviewed(baseline).toBytes(), StandardCharsets.UTF_8)
            .replace("pilot-permit-support-read", "pilot-permit-support-reaD");
    PolicyBundle expiredContents =
        PilotBaseline.bundle(
            DevFixtures.ACME,
            Environment.SANDBOX,
            1,
            Instant.now().minus(Duration.ofDays(10)),
            Duration.ofDays(1));
    Path dir =
        p.policy.directory(
            "none",
            Map.of(
                "tampered.json", tampered.getBytes(StandardCharsets.UTF_8),
                "unreviewed.json", authorOnly(baseline).toBytes(),
                "expired.json", p.policy.reviewed(expiredContents).toBytes()));
    long before = p.providerLog().size();
    try (ServiceUnderTest broker =
        p.startBroker(
            db,
            dir,
            Map.of(
                "fuzegate.policy.admission-burst",
                "2",
                "fuzegate.policy.admission-per-second",
                "1"))) {
      String proposal = ticket("task-a-support", "ticket-A-7");
      HttpResponse<String> response = p.propose(broker, p.token(DevFixtures.RUN_A), proposal);
      assertThat(response.statusCode()).as(response.body()).isEqualTo(503);
      assertThat(p.parse(response.body())).containsEntry("error_code", "POLICY_UNAVAILABLE");
      assertThat(record(db, requestId(proposal)))
          .containsEntry("outcome", "DENIED")
          .containsEntry("reason_code", "POLICY_UNAVAILABLE");
      assertThat(ledger(db)).isEmpty();

      // Cheap checks first: the admission limit refuses before the body is even read.
      p.propose(broker, p.token(DevFixtures.RUN_A), ticket(null, "ticket-A-7"));
      HttpResponse<String> limited =
          p.propose(broker, p.token(DevFixtures.RUN_A), ticket(null, "ticket-A-7"));
      assertThat(limited.statusCode()).isEqualTo(429);
      assertThat(p.parse(limited.body())).containsEntry("error_code", "RATE_LIMITED");
    }
    assertThat(p.providerLog()).hasSize((int) before);
  }

  @Test
  @Tag("AT-ROOT-02")
  void narrowingActivatesAtOnceExpansionWaitsForReviewAndOldRevisionsNeverReturn()
      throws Exception {
    String db = database("fuzegate_policy_ledger");
    PolicyBundle v1 = acme(1);
    Path dir = p.policy.directory("ledger", Map.of("v1.json", p.policy.reviewed(v1).toBytes()));
    Map<String, String> fastReload = Map.of("fuzegate.policy.reload-interval", "500ms");
    try (ServiceUnderTest broker = p.startBroker(db, dir, fastReload)) {
      String first = order("order-A-1");
      HttpResponse<String> served = p.propose(broker, p.token(DevFixtures.RUN_A), first);
      assertThat(served.statusCode()).as(served.body()).isEqualTo(200);
      assertThat(record(db, requestId(first)))
          .containsEntry("reason_code", "SERVED")
          .containsEntry("policy_bundle_digest", v1.digest().value())
          .containsEntry("policy_revision", 1L);

      // Emergency narrowing: an added forbid, author-signed only, activates immediately.
      List<BundlePolicy> narrowed = new ArrayList<>(PilotBaseline.POLICIES);
      narrowed.add(
          new BundlePolicy(
              "incident-forbid-order-reads",
              PolicyEffect.FORBID,
              "forbid (principal, action == FuzeGate::Action::\"support.read\", resource)"
                  + " when { resource.kind == \"ORDER\" };"));
      PolicyBundle v2 = next(v1, 2, narrowed);
      Files.write(dir.resolve("v2.json"), authorOnly(v2).toBytes());
      await(
          () ->
              p.propose(broker, p.token(DevFixtures.RUN_A), order("order-A-1")).statusCode()
                  == 403);
      long orderReads = p.providerAccesses("order-A-1");
      String denied = order("order-A-1");
      HttpResponse<String> forbidden = p.propose(broker, p.token(DevFixtures.RUN_A), denied);
      assertThat(p.parse(forbidden.body())).containsEntry("error_code", "ACTION_DENIED");
      assertThat(record(db, requestId(denied)))
          .containsEntry("reason_code", "POLICY_DENIED")
          .containsEntry("policy_revision", 2L);
      assertThat(p.providerAccesses("order-A-1")).isEqualTo(orderReads);
      assertThat(
              p.propose(broker, p.token(DevFixtures.RUN_A), ticket(null, "ticket-A-7"))
                  .statusCode())
          .isEqualTo(200);

      // Expansion without a reviewer (the forbid removed again) never activates.
      Files.write(
          dir.resolve("v3.json"), authorOnly(next(v1, 3, PilotBaseline.POLICIES)).toBytes());
      Thread.sleep(2_000);
      assertThat(p.propose(broker, p.token(DevFixtures.RUN_A), order("order-A-1")).statusCode())
          .isEqualTo(403);
      assertThat(ledger(db)).containsExactly(1L, 2L);
    }

    // Restart with only the old revision on disk: rollback is refused, nothing is active.
    Path onlyOld =
        p.policy.directory("ledger-rollback", Map.of("v1.json", p.policy.reviewed(v1).toBytes()));
    long before = p.providerLog().size();
    try (ServiceUnderTest restarted = p.startBroker(db, onlyOld, Map.of())) {
      HttpResponse<String> response =
          p.propose(restarted, p.token(DevFixtures.RUN_A), ticket(null, "ticket-A-7"));
      assertThat(response.statusCode()).isEqualTo(503);
      assertThat(p.parse(response.body())).containsEntry("error_code", "POLICY_UNAVAILABLE");
    }
    assertThat(p.providerLog()).hasSize((int) before);
    assertThat(ledger(db)).containsExactly(1L, 2L);
  }

  @Test
  @Tag("AT-TASK-04")
  @Tag("AT-TASK-09")
  void principalAndWorkloadAuthorityAreBothRequiredAndDenialsAreSanitized() throws Exception {
    String db = database("fuzegate_policy_authority");
    Map<String, byte[]> files = new HashMap<>();
    for (PolicyBundle bundle : PolicyFiles.baselines()) {
      files.put(bundle.bundleId() + ".json", p.policy.reviewed(bundle).toBytes());
    }
    Path dir = p.policy.directory("authority", files);
    try (Connection migrator = p.db.connect(DbRole.MIGRATOR, db)) {
      exec(
          migrator,
          "delete from fuzegate.principal_operation_grants where tenant_id = ? and principal_id = ?",
          DevFixtures.RUN_B.tenant().value(),
          DevFixtures.RUN_B.principal());
      exec(
          migrator,
          "delete from fuzegate.workload_operation_grants where tenant_id = ? and workload_id = ?",
          DevFixtures.RUN_G.tenant().value(),
          DevFixtures.RUN_G.workload());
    }
    long before = p.providerLog().size();
    try (ServiceUnderTest broker = p.startBroker(db, dir, Map.of())) {
      record Case(DevFixtures.SyntheticRun run, String ticketId, String internal) {}
      for (Case c :
          List.of(
              new Case(DevFixtures.RUN_B, "ticket-B-3", "PRINCIPAL_NOT_AUTHORIZED"),
              new Case(DevFixtures.RUN_G, "ticket-G-2", "WORKLOAD_NOT_AUTHORIZED"))) {
        String proposal = ticket(null, c.ticketId());
        HttpResponse<String> response = p.propose(broker, p.token(c.run()), proposal);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(403);
        assertThat(p.parse(response.body())).containsEntry("error_code", "ACTION_DENIED");
        assertThat(response.body()).doesNotContain(c.internal());
        assertThat(record(db, requestId(proposal))).containsEntry("reason_code", c.internal());
      }
      assertThat(p.providerLog()).hasSize((int) before);

      // Customer A (authority intact) is still served; its record API shows sanitized codes only.
      HttpResponse<String> served =
          p.propose(broker, p.token(DevFixtures.RUN_A), ticket(null, "ticket-A-7"));
      assertThat(served.statusCode()).as(served.body()).isEqualTo(200);
      String foreignTask = ticket("task-b-support", "ticket-A-7");
      HttpResponse<String> hinted = p.propose(broker, p.token(DevFixtures.RUN_A), foreignTask);
      assertThat(p.parse(hinted.body())).containsEntry("error_code", "TASK_UNAVAILABLE");
      String recordId = latestRecordId(db, requestId(foreignTask));
      HttpResponse<String> view =
          broker.get(
              "/v1/access-records/" + recordId,
              Map.of("Authorization", "Bearer " + p.token(DevFixtures.RUN_A)));
      assertThat(view.statusCode()).isEqualTo(200);
      assertThat(p.parse(view.body())).containsEntry("reason_code", "TASK_UNAVAILABLE");
      assertThat(view.body()).doesNotContain("TASK_NOT_ASSIGNED").doesNotContain("task-b-support");
    }
  }

  private String latestRecordId(String database, String requestId) throws SQLException {
    try (Connection c = p.db.connect(DbRole.MIGRATOR, database);
        PreparedStatement s =
            c.prepareStatement(
                "select record_id from fuzegate.access_records where request_id = ?")) {
      s.setString(1, requestId);
      try (ResultSet rows = s.executeQuery()) {
        assertThat(rows.next()).isTrue();
        return rows.getString(1);
      }
    }
  }
}
