package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.identity.OperatorTokens;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.supervisor.SupervisorApplication;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.ServiceUnderTest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Phase 11: the real supervisor service (its own Spring process, listener, database role and pool)
 * over HTTP, with operator tokens from a pinned operator issuer (development signing key;
 * enterprise MFA is BLOCKED, H-6). Only registered operators reach the kill path, with exact
 * request binding and single use; a kill needs its scope confirmed and a recovery needs the
 * recovery permission, the reviewed generation and a recorded revocation. The service renews kill
 * leases itself. With every ordinary database slot taken, the admin path still answers and writes
 * the kill.
 */
@Tag("INV-10")
class SupervisorAdminIT {

  static final String OPERATOR_ISSUER = "https://operators.p11.test";

  private DispatchHarness h;
  private ServiceUnderTest supervisor;
  private final ECKey operatorKey = SigningKeys.generate("op-p11-k1");
  private final TokenIssuer operators = new TokenIssuer(operatorKey, OPERATOR_ISSUER);

  @AfterEach
  void close() throws Exception {
    if (supervisor != null) {
      supervisor.close();
    }
    if (h != null) {
      h.close();
    }
  }

  private void start(Path dir, String name) throws Exception {
    h = new DispatchHarness(name, true);
    h.world.owner(
        "insert into fuzegate.operators (issuer, subject, tenant_id, operator_id, may_kill,"
            + " may_recover, status) values"
            + " (?, 'alice-oncall', ?, 'op-alice', true, false, 'ACTIVE'),"
            + " (?, 'bob-lead', ?, 'op-bob', false, true, 'ACTIVE'),"
            + " (?, 'mallory', ?, 'op-mallory', true, true, 'REVOKED')",
        OPERATOR_ISSUER,
        B2World.TENANT,
        OPERATOR_ISSUER,
        B2World.TENANT,
        OPERATOR_ISSUER,
        B2World.TENANT);
    Path trust = dir.resolve("operators.jwks.json");
    Files.writeString(trust, SigningKeys.publicJwkSet(operatorKey));
    Map<String, String> p =
        ServiceUnderTest.baseProperties(
            h.world.p.db.jdbcUrl(h.world.database),
            DbRole.SUPERVISOR.roleName(),
            h.world.p.db.password(DbRole.SUPERVISOR));
    p.put("fuzegate.supervisor.instance-id", "sup-p11-it");
    p.put("fuzegate.supervisor.operator-issuer", OPERATOR_ISSUER);
    p.put("fuzegate.supervisor.operator-trust-root-file", trust.toString());
    p.put("fuzegate.supervisor.leases.enabled", "true");
    p.put("fuzegate.supervisor.leases.ttl", "PT15S");
    p.put("fuzegate.supervisor.leases.renew-interval", "PT2S");
    p.put("fuzegate.supervisor.task-stop.scan-interval", "PT1H");
    supervisor = ServiceUnderTest.start(SupervisorApplication.class, p);
  }

  private HttpResponse<String> post(String path, String body, String subject) {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    String token = OperatorTokens.issue(operators, subject, "POST", path, bytes, Instant.now());
    return supervisor.post(path, bytes, Map.of("Authorization", "Bearer " + token));
  }

  private HttpResponse<String> get(String path, String subject) {
    String token =
        OperatorTokens.issue(operators, subject, "GET", path, new byte[0], Instant.now());
    return supervisor.get(path, Map.of("Authorization", "Bearer " + token));
  }

  private static JsonObject json(HttpResponse<String> r) {
    return StrictJsonParser.parseObject(
        r.body().getBytes(StandardCharsets.UTF_8), ParseLimits.TRUSTED_RECORD);
  }

  private static String text(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private static String tenantKill(String reason) {
    return "{\"tenant_id\":\""
        + B2World.TENANT
        + "\",\"reason_code\":\""
        + reason
        + "\",\"confirm_scope\":\"TENANT:"
        + B2World.TENANT
        + "\"}";
  }

  /**
   * AT-KILL-04, ADV-10: only a registered operator's exact, fresh request reaches the kill path.
   */
  @Test
  @Tag("AT-KILL-04")
  @Tag("ADV-10")
  void onlyARegisteredOperatorsExactRequestReachesTheKillPath(@TempDir Path dir) throws Exception {
    start(dir, "p11_admin_auth");
    String path = "/v1/admin/kills";
    String body = tenantKill("OPERATOR_HALT");
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    Map<String, Integer> refused = new LinkedHashMap<>();
    refused.put("no-token", supervisor.post(path, bytes, Map.of()).statusCode());
    // A broker service token (another issuer, type and audience) is not an operator token.
    TokenIssuer broker =
        new TokenIssuer(SigningKeys.generate("svc-p11"), "https://broker.p11.test");
    refused.put(
        "broker-service-token",
        supervisor
            .post(
                path,
                bytes,
                Map.of(
                    "Authorization", "Bearer " + ServiceTokens.issue(broker, bytes, Instant.now())))
            .statusCode());
    // An operator token from another issuer key (a forged operator).
    TokenIssuer forged = new TokenIssuer(SigningKeys.generate("op-p11-k1"), OPERATOR_ISSUER);
    refused.put(
        "forged-operator-key",
        supervisor
            .post(
                path,
                bytes,
                Map.of(
                    "Authorization",
                    "Bearer "
                        + OperatorTokens.issue(
                            forged, "alice-oncall", "POST", path, bytes, Instant.now())))
            .statusCode());
    // Bound to another path, and to another body.
    refused.put(
        "other-path",
        supervisor
            .post(
                path,
                bytes,
                Map.of(
                    "Authorization",
                    "Bearer "
                        + OperatorTokens.issue(
                            operators,
                            "alice-oncall",
                            "POST",
                            "/v1/admin/recoveries",
                            bytes,
                            Instant.now())))
            .statusCode());
    refused.put(
        "other-body",
        supervisor
            .post(
                path,
                bytes,
                Map.of(
                    "Authorization",
                    "Bearer "
                        + OperatorTokens.issue(
                            operators,
                            "alice-oncall",
                            "POST",
                            path,
                            tenantKill("OTHER_REASON").getBytes(StandardCharsets.UTF_8),
                            Instant.now())))
            .statusCode());
    // Single use: the same token twice.
    String once =
        OperatorTokens.issue(
            operators,
            "alice-oncall",
            "GET",
            "/v1/admin/tenants/" + B2World.TENANT + "/kill-state",
            new byte[0],
            Instant.now());
    Map<String, String> auth = Map.of("Authorization", "Bearer " + once);
    assertThat(
            supervisor
                .get("/v1/admin/tenants/" + B2World.TENANT + "/kill-state", auth)
                .statusCode())
        .isEqualTo(200);
    refused.put(
        "replayed",
        supervisor.get("/v1/admin/tenants/" + B2World.TENANT + "/kill-state", auth).statusCode());
    assertThat(refused.values()).containsOnly(401);

    Map<String, Integer> forbidden = new LinkedHashMap<>();
    forbidden.put("unregistered", post(path, body, "eve").statusCode());
    forbidden.put("revoked-operator", post(path, body, "mallory").statusCode());
    forbidden.put("recover-only-operator-kills", post(path, body, "bob-lead").statusCode());
    assertThat(forbidden.values()).containsOnly(403);

    Map<String, Integer> malformed = new LinkedHashMap<>();
    malformed.put(
        "scope-not-confirmed",
        post(
                path,
                "{\"tenant_id\":\""
                    + B2World.TENANT
                    + "\",\"reason_code\":\"OPERATOR_HALT\","
                    + "\"confirm_scope\":\"TENANT:tenant-globex\"}",
                "alice-oncall")
            .statusCode());
    // An invalid run never widens into a tenant-wide kill.
    malformed.put(
        "invalid-run",
        post(
                path,
                "{\"tenant_id\":\""
                    + B2World.TENANT
                    + "\",\"run_id\":\"bad run\","
                    + "\"reason_code\":\"OPERATOR_HALT\",\"confirm_scope\":\"TENANT:"
                    + B2World.TENANT
                    + "\"}",
                "alice-oncall")
            .statusCode());
    malformed.put(
        "unknown-member",
        post(
                path,
                "{\"tenant_id\":\""
                    + B2World.TENANT
                    + "\",\"reason_code\":\"OPERATOR_HALT\","
                    + "\"confirm_scope\":\"TENANT:"
                    + B2World.TENANT
                    + "\",\"force\":true}",
                "alice-oncall")
            .statusCode());
    assertThat(malformed.values()).containsOnly(400);
    // Nothing was killed by any refused request.
    assertThat(
            h.world.query(
                "select state from fuzegate.kill_switches where tenant_id = ?", B2World.TENANT))
        .containsExactly(Map.of("state", "LIVE"));
    h.world.evidence(
        "admin-authorization",
        Map.of("unauthenticated", refused, "forbidden", forbidden, "malformed", malformed));
  }

  /**
   * AT-KILL-01, AT-KILL-06: the service renews the leases itself; a kill over the admin path halts
   * dispatch at a new generation; the report is honest about what it cannot verify (no runtime
   * actuator is configured here: UNVERIFIED); a run kill revokes the run; recovery needs the
   * recovery permission and the reviewed generation.
   */
  @Test
  @Tag("AT-KILL-01")
  @Tag("AT-KILL-06")
  @Tag("GNG-07")
  void aKillOverTheAdminPathHaltsDispatchAndOnlyARecoveryOperatorResumes(@TempDir Path dir)
      throws Exception {
    start(dir, "p11_admin_kill");
    h.leasing(false);
    // The service's own lease keeper holds the lease.
    long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
    while (h.world.single("select count(*) from fuzegate.kill_leases where holder = 'sup-p11-it'")
            == 0
        && System.nanoTime() < deadline) {
      Thread.sleep(250);
    }
    assertThat(
            h.world.single("select count(*) from fuzegate.kill_leases where holder = 'sup-p11-it'"))
        .isEqualTo(1L);
    List<String> orders = h.world.orders(2, 20_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed c = h.committed(task, orders.get(0), 1_000, true);

    HttpResponse<String> kill =
        post("/v1/admin/kills", tenantKill("OPERATOR_HALT"), "alice-oncall");
    assertThat(kill.statusCode()).as(kill.body()).isEqualTo(202);
    JsonObject engaged = json(kill);
    assertThat(text(engaged, "database")).isEqualTo("WRITTEN");
    assertThat(text(engaged, "outcome")).isEqualTo("ENGAGED");
    assertThat(((JsonInteger) engaged.get("kill_generation").orElseThrow()).value()).isEqualTo(1);
    String killId = text(engaged, "kill_id");
    assertThat(h.dispatcher().dispatch(c.order())).isInstanceOf(DispatchResult.Refused.class);
    assertThat(h.refunds(orders.get(0))).isEmpty();

    // The report, once containment ran: honest about what it cannot confirm.
    JsonObject report = null;
    deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
    while (System.nanoTime() < deadline) {
      HttpResponse<String> r = get("/v1/admin/kills/" + killId, "alice-oncall");
      assertThat(r.statusCode()).isEqualTo(200);
      report = json(r);
      if (((JsonObject) report.get("steps").orElseThrow()).get("verification").isPresent()) {
        break;
      }
      Thread.sleep(250);
    }
    JsonObject q = (JsonObject) report.get("quiescence").orElseThrow();
    assertThat(text(q, "verdict")).isEqualTo("UNVERIFIED");
    assertThat(text(q, "runtime")).isEqualTo("NOT_CONFIGURED");
    assertThat(get("/v1/admin/kills/" + killId, "bob-lead").statusCode()).isEqualTo(403);

    // Recovery: the kill-only operator cannot; a stale generation is refused; then it resumes.
    String recovery =
        "{\"tenant_id\":\""
            + B2World.TENANT
            + "\",\"expected_generation\":%d,"
            + "\"reason_code\":\"INCIDENT_CLOSED\",\"confirm_scope\":\"TENANT:"
            + B2World.TENANT
            + "\"}";
    assertThat(post("/v1/admin/recoveries", recovery.formatted(1), "alice-oncall").statusCode())
        .isEqualTo(403);
    HttpResponse<String> stale = post("/v1/admin/recoveries", recovery.formatted(0), "bob-lead");
    assertThat(stale.statusCode()).isEqualTo(409);
    assertThat(text(json(stale), "outcome")).isEqualTo("GENERATION_MOVED");
    HttpResponse<String> recovered =
        post("/v1/admin/recoveries", recovery.formatted(1), "bob-lead");
    assertThat(recovered.statusCode()).as(recovered.body()).isEqualTo(200);
    assertThat(((JsonInteger) json(recovered).get("kill_generation").orElseThrow()).value())
        .isEqualTo(2);
    // The old binding is never current again.
    assertThat(h.dispatcher().dispatch(c.order())).isInstanceOf(DispatchResult.Refused.class);
    assertThat(h.refunds(orders.get(0))).isEmpty();

    // A run kill revokes the run (terminal); an unknown run is not found and kills nothing.
    String runKill =
        "{\"tenant_id\":\""
            + B2World.TENANT
            + "\",\"run_id\":\"%s\","
            + "\"reason_code\":\"OPERATOR_RUN_HALT\",\"confirm_scope\":\"RUN:%s\"}";
    assertThat(
            post("/v1/admin/kills", runKill.formatted("run-missing", "run-missing"), "alice-oncall")
                .statusCode())
        .isEqualTo(404);
    HttpResponse<String> run =
        post(
            "/v1/admin/kills",
            runKill.formatted(DispatchHarness.RUN, DispatchHarness.RUN),
            "alice-oncall");
    assertThat(run.statusCode()).as(run.body()).isEqualTo(202);
    assertThat(
            h.world.query("select status from fuzegate.runs where run_id = ?", DispatchHarness.RUN))
        .containsExactly(Map.of("status", "REVOKED"));
    h.world.evidence(
        "admin-kill-recovery", Map.of("kill", engaged.toString(), "recovered", recovered.body()));
  }

  /**
   * AT-KILL-03, FS-10: ordinary overload does not starve the kill path. Every ordinary connection
   * slot is taken and 16 threads keep trying to open more, while the supervisor's admin path writes
   * a kill within a bound, through its own pool and the slots PostgreSQL reserves for its role.
   */
  @Test
  @Tag("AT-KILL-03")
  @Tag("FS-10")
  void theAdminPathAnswersWhileOrdinaryCapacityIsExhausted(@TempDir Path dir) throws Exception {
    start(dir, "p11_admin_saturation");
    List<Connection> held = new ArrayList<>();
    AtomicBoolean flooding = new AtomicBoolean(true);
    AtomicLong refusedAttempts = new AtomicLong();
    ExecutorService flood = Executors.newFixedThreadPool(16);
    Map<String, Object> evidence = new LinkedHashMap<>();
    try {
      String state = null;
      for (int i = 0; i < 200 && state == null; i++) {
        try {
          held.add(h.world.connect(DbRole.BROKER));
        } catch (SQLException e) {
          state = e.getSQLState();
        }
      }
      assertThat(state).isEqualTo("53300");
      for (int i = 0; i < 16; i++) {
        flood.execute(
            () -> {
              while (flooding.get()) {
                // A connection storm from an ordinary role: every attempt is refused (53300).
                try (Connection c = h.world.connect(DbRole.EXECUTOR)) {
                  c.isValid(1);
                } catch (SQLException e) {
                  refusedAttempts.incrementAndGet();
                }
              }
            });
      }
      Thread.sleep(500);
      long start = System.nanoTime();
      HttpResponse<String> kill =
          post("/v1/admin/kills", tenantKill("OPERATOR_HALT"), "alice-oncall");
      long millis = (System.nanoTime() - start) / 1_000_000;
      assertThat(kill.statusCode()).as(kill.body()).isEqualTo(202);
      assertThat(text(json(kill), "database")).isEqualTo("WRITTEN");
      assertThat(millis).isLessThan(5_000);
      evidence.put("ordinary_slots_taken", held.size());
      evidence.put("kill_http_round_trip_ms", millis);
    } finally {
      flooding.set(false);
      flood.shutdown();
      flood.awaitTermination(10, java.util.concurrent.TimeUnit.SECONDS);
      for (Connection c : List.copyOf(held)) {
        try {
          c.close();
        } catch (SQLException ignored) {
          // closing a test connection
        }
      }
    }
    evidence.put("ordinary_connection_attempts_refused", refusedAttempts.get());
    assertThat(
            h.world.query(
                "select state from fuzegate.kill_switches where tenant_id = ?", B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED"));
    h.world.evidence("admin-saturation", evidence);
  }
}
