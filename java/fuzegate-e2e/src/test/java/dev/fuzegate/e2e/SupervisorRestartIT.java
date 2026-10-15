package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.identity.OperatorTokens;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.ServiceUnderTest;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Repairs N-1 and N-2 through the real supervisor service, each instance in its OWN JVM ({@link
 * SupervisorProcess}) with a {@link SyntheticActuator} whose independent log file is the platform
 * oracle (AT-KPR-05..06). Real PostgreSQL; the supervisor role's database path is removed by the
 * server (logins refused, sessions ended); the latch store is a real directory. AT-KPR-05..06 were
 * first run against the pre-repair code (red; evidence retained).
 */
@Tag("INV-10")
@Tag("GNG-07")
class SupervisorRestartIT {

  private static final String OPERATOR_ISSUER = "https://operators.kpr.test";
  private static final String KILLS = "/v1/admin/kills";

  private final ECKey operatorKey = SigningKeys.generate("op-kpr-k1");
  private final TokenIssuer operators = new TokenIssuer(operatorKey, OPERATOR_ISSUER);
  private final HttpClient http =
      HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
  private final List<Child> children = new ArrayList<>();
  private DispatchHarness h;
  private Path trust;

  /** A supervisor in its own JVM. */
  record Child(Process process, int port) implements AutoCloseable {
    @Override
    public void close() throws IOException {
      process.getOutputStream().close();
      try {
        if (!process.waitFor(30, TimeUnit.SECONDS)) {
          process.destroyForcibly().waitFor(30, TimeUnit.SECONDS);
        }
      } catch (InterruptedException e) {
        process.destroyForcibly();
        Thread.currentThread().interrupt();
      }
    }

    /** Kills the process without any shutdown (a crash). */
    void crash() throws InterruptedException {
      process.destroyForcibly().waitFor(30, TimeUnit.SECONDS);
    }
  }

  @AfterEach
  void close() throws Exception {
    try {
      for (Child c : children) {
        c.close();
      }
      if (h != null) {
        h.world.p.db.administer("alter role fuzegate_supervisor login");
      }
    } finally {
      if (h != null) {
        h.close();
      }
    }
  }

  private void world(String name, Path dir) throws Exception {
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
    trust = dir.resolve("operators.jwks.json");
    Files.writeString(trust, SigningKeys.publicJwkSet(operatorKey));
  }

  /** Starts a supervisor JVM; its whole output goes to a retained log under target/b2-evidence. */
  private Child supervisor(String instance, Path latchDir, Path actuatorLog) throws Exception {
    Map<String, String> p =
        ServiceUnderTest.baseProperties(
            h.world.p.db.jdbcUrl(h.world.database), DbRole.SUPERVISOR.roleName(), "unused");
    p.remove("spring.datasource.password");
    p.put("fuzegate.supervisor.instance-id", instance);
    p.put("fuzegate.supervisor.operator-issuer", OPERATOR_ISSUER);
    p.put("fuzegate.supervisor.operator-trust-root-file", trust.toString());
    p.put("fuzegate.supervisor.leases.enabled", "true");
    p.put("fuzegate.supervisor.leases.ttl", "PT15S");
    p.put("fuzegate.supervisor.leases.renew-interval", "PT2S");
    p.put("fuzegate.supervisor.task-stop.scan-interval", "PT1H");
    p.put("fuzegate.supervisor.latch-directory", latchDir.toString());
    StringBuilder text = new StringBuilder();
    p.forEach((k, v) -> text.append(k).append('=').append(v).append('\n'));
    Path properties = Files.createTempFile("fg-supervisor-", ".properties");
    Files.writeString(properties, text.toString());
    Path logs = Path.of("target", "b2-evidence", "supervisor-children");
    Files.createDirectories(logs);
    Path log =
        Files.createFile(
            logs.resolve(instance + "-" + System.nanoTime() + ".log").toAbsolutePath());
    ProcessBuilder builder =
        new ProcessBuilder(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-cp",
            System.getProperty("java.class.path"),
            SupervisorProcess.class.getName(),
            properties.toString());
    builder
        .environment()
        .put(SupervisorProcess.PASSWORD_ENV, h.world.p.db.password(DbRole.SUPERVISOR));
    builder.environment().put(SyntheticActuator.LOG_ENV, actuatorLog.toString());
    builder.redirectErrorStream(true);
    builder.redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile()));
    Process process = builder.start();
    Instant deadline = Instant.now().plusSeconds(120);
    while (Instant.now().isBefore(deadline) && process.isAlive()) {
      for (String line : Files.readAllLines(log, StandardCharsets.UTF_8)) {
        if (line.startsWith("READY ")) {
          Child c = new Child(process, Integer.parseInt(line.substring(6).strip()));
          children.add(c);
          return c;
        }
      }
      Thread.sleep(200);
    }
    process.destroyForcibly();
    throw new IOException("supervisor child did not start; see " + log);
  }

  private HttpResponse<String> send(Child c, String method, String path, String body, String token)
      throws Exception {
    HttpRequest.Builder b =
        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + c.port() + path))
            .timeout(Duration.ofSeconds(30))
            .header("Content-Type", "application/json");
    if (token != null) {
      b.header("Authorization", "Bearer " + token);
    }
    b.method(
        method,
        body == null
            ? HttpRequest.BodyPublishers.noBody()
            : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
    return http.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
  }

  private HttpResponse<String> post(Child c, String body, String subject) throws Exception {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    return send(
        c,
        "POST",
        KILLS,
        body,
        OperatorTokens.issue(operators, subject, "POST", KILLS, bytes, Instant.now()));
  }

  private HttpResponse<String> report(Child c, String killId, String subject) throws Exception {
    String path = KILLS + "/" + killId;
    return send(
        c,
        "GET",
        path,
        null,
        OperatorTokens.issue(operators, subject, "GET", path, new byte[0], Instant.now()));
  }

  private static JsonObject json(HttpResponse<String> r) {
    return StrictJsonParser.parseObject(
        r.body().getBytes(StandardCharsets.UTF_8), ParseLimits.TRUSTED_RECORD);
  }

  private static String text(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private static String tenantKill(String confirm) {
    return "{\"tenant_id\":\""
        + B2World.TENANT
        + "\",\"reason_code\":\"OPERATOR_HALT\",\"confirm_scope\":\""
        + confirm
        + "\"}";
  }

  private interface Check {
    boolean holds() throws Exception;
  }

  private static void await(Check check, Duration timeout, String what) throws Exception {
    long deadline = System.nanoTime() + timeout.toNanos();
    while (System.nanoTime() < deadline) {
      if (check.holds()) {
        return;
      }
      Thread.sleep(200);
    }
    throw new AssertionError("timed out waiting for " + what);
  }

  private static long ops(Path log, String op) throws IOException {
    return SyntheticActuator.read(log).stream().filter((op + " " + B2World.TENANT)::equals).count();
  }

  private long leasesHeldBy(String holder) throws Exception {
    return (Long)
        h.world.single("select count(*) from fuzegate.kill_leases where holder = ?", holder);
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

  /**
   * AT-KPR-05 (N-1, admin path): with a latch store that cannot be written, unauthenticated,
   * unauthorized, revoked and malformed requests still become nothing (no latch, platform call or
   * kill), while an authorized kill is written and contained and reports its latch FAILED.
   */
  @Test
  @Tag("AT-KPR-05")
  @Tag("AT-KILL-04")
  void anAuthorizedKillProceedsWithAnUnwritableLatchAndNothingElseBecomesAKill(@TempDir Path dir)
      throws Exception {
    world("kpr_admin", dir);
    h.leasing(false);
    Path latchDir = Files.createDirectories(dir.resolve("latches"));
    KillPathRepairIT.breakLatchStore(latchDir);
    Path actuatorLog = dir.resolve("actuator-admin.log");
    Child s = supervisor("sup-kpr-admin", latchDir, actuatorLog);
    await(() -> leasesHeldBy("sup-kpr-admin") > 0, Duration.ofSeconds(30), "a lease renewal");

    String body = tenantKill("TENANT:" + B2World.TENANT);
    assertThat(send(s, "POST", KILLS, body, null).statusCode()).isEqualTo(401);
    assertThat(post(s, body, "bob-lead").statusCode()).as("no kill permission").isEqualTo(403);
    assertThat(post(s, body, "mallory").statusCode()).as("revoked operator").isEqualTo(403);
    assertThat(post(s, "{\"tenant_id\":", "alice-oncall").statusCode()).isEqualTo(400);
    assertThat(post(s, tenantKill("TENANT:tenant-other"), "alice-oncall").statusCode())
        .as("unconfirmed scope")
        .isEqualTo(400);
    assertThat(SyntheticActuator.read(actuatorLog)).as("no platform call").isEmpty();
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.containment_events where tenant_id = ?",
                B2World.TENANT))
        .isEqualTo(0L);
    assertThat(Files.exists(latchDir.resolve("kill-latches.txt"))).isFalse();

    HttpResponse<String> kill = post(s, body, "alice-oncall");
    assertThat(kill.statusCode()).as(kill.body()).isEqualTo(202);
    JsonObject engaged = json(kill);
    assertThat(text(engaged, "database")).isEqualTo("WRITTEN");
    assertThat(text(engaged, "outcome")).isEqualTo("ENGAGED");
    assertThat(text(engaged, "latch_persistence")).isEqualTo("FAILED");
    String killId = text(engaged, "kill_id");
    await(
        () -> ops(actuatorLog, "cut") >= 1 && ops(actuatorLog, "stop") >= 1,
        Duration.ofSeconds(30),
        "the platform cut and stop");
    await(
        () ->
            ((JsonObject) json(report(s, killId, "alice-oncall")).get("steps").orElseThrow())
                .get("verification")
                .isPresent(),
        Duration.ofSeconds(60),
        "the verification");
    assertThat(text(json(report(s, killId, "alice-oncall")), "latch_persistence"))
        .isEqualTo("FAILED");
    assertThat(
            h.world.query(
                "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED", "generation", 1L));
    assertThat(Files.exists(latchDir.resolve("kill-latches.txt")))
        .as("no durability is claimed")
        .isFalse();
  }

  /**
   * AT-KPR-06 (N-2): a kill is latched durably while the supervisor has no database, then that
   * supervisor crashes. A NEW supervisor JVM, still without its database, loads the pending latch
   * and has the platform cut egress and stop the workload before the database returns. When it
   * returns, the deferred steps complete once: one engagement, one revocation, a verification, no
   * lease for the halted tenant and no provider effect.
   */
  @Test
  @Tag("AT-KPR-06")
  @Tag("AT-KILL-02")
  @Tag("AT-KILL-08")
  void aPendingLatchLoadedAfterACrashStopsThePlatformBeforeTheDatabaseReturns(@TempDir Path dir)
      throws Exception {
    world("kpr_restart", dir);
    List<String> orders = h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed c = h.committed(task, orders.get(0), 1_000, true);
    h.leasing(false);
    Path latchDir = Files.createDirectories(dir.resolve("latches"));
    Path firstLog = dir.resolve("actuator-first.log");
    Path secondLog = dir.resolve("actuator-second.log");
    Child first = supervisor("sup-kpr-1", latchDir, firstLog);
    await(() -> leasesHeldBy("sup-kpr-1") > 0, Duration.ofSeconds(30), "a lease renewal");
    Thread.sleep(3_000); // a further tick refreshes the last-known operator registry

    String killId;
    try {
      supervisorDatabase(false);
      HttpResponse<String> kill =
          post(first, tenantKill("TENANT:" + B2World.TENANT), "alice-oncall");
      assertThat(kill.statusCode()).as(kill.body()).isEqualTo(202);
      JsonObject engaged = json(kill);
      assertThat(text(engaged, "database")).isEqualTo("PENDING");
      assertThat(text(engaged, "authorized_from")).isEqualTo("LAST_KNOWN_REGISTRY");
      killId = text(engaged, "kill_id");
      assertThat(KillPathRepairIT.latchLine(latchDir, killId))
          .hasValueSatisfying(l -> assertThat(l).endsWith(" P"));
      await(() -> ops(firstLog, "stop") >= 1, Duration.ofSeconds(30), "the first stop");
      first.crash();

      supervisor("sup-kpr-2", latchDir, secondLog);
      // N-2: the platform acts for the loaded latch while the database is still unavailable.
      await(
          () -> ops(secondLog, "cut") >= 1 && ops(secondLog, "stop") >= 1,
          Duration.ofSeconds(30),
          "the restarted supervisor's platform cut and stop without its database");
      assertThat(
              h.world.query(
                  "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                  B2World.TENANT))
          .as("the database still does not know the kill")
          .containsExactly(Map.of("state", "LIVE", "generation", 0L));
      assertThat(
              h.world.single(
                  "select count(*) from pg_roles where rolname = 'fuzegate_supervisor'"
                      + " and rolcanlogin"))
          .as("the supervisor role still cannot log in")
          .isEqualTo(0L);
      // No supervisor renewed the lease: dispatch is denied.
      await(
          () ->
              (Long)
                      h.world.single(
                          "select count(*) from fuzegate.kill_leases where tenant_id = ?"
                              + " and expires_at > clock_timestamp()",
                          B2World.TENANT)
                  == 0,
          Duration.ofSeconds(30),
          "the lease to run out");
      DispatchResult r = h.dispatcher().dispatch(c.order());
      assertThat(r).isInstanceOf(DispatchResult.Refused.class);
      assertThat(((DispatchResult.Refused) r).reason())
          .isEqualTo(DispatchRefusal.KILL_LEASE_EXPIRED);
      assertThat(h.refunds(orders.get(0))).isEmpty();
    } finally {
      supervisorDatabase(true);
    }
    // The database returns: the restarted supervisor writes the kill and completes the rest once.
    String id = killId;
    await(
        () ->
            h.world
                .query(
                    "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                    B2World.TENANT)
                .equals(List.of(Map.of("state", "HALTED", "generation", 1L))),
        Duration.ofSeconds(60),
        "the kill to be written");
    await(() -> events(id, "QUIESCENCE_REPORT") >= 1, Duration.ofSeconds(60), "verification");
    assertThat(events(id, "KILL_ENGAGED")).isEqualTo(1L);
    assertThat(events(id, "AUTHORITY_REVOKED")).isEqualTo(1L);
    Child second = children.get(children.size() - 1);
    JsonObject report = json(report(second, id, "alice-oncall"));
    assertThat(text(report, "database")).isEqualTo("WRITTEN");
    assertThat(text(report, "latch_persistence")).isEqualTo("DURABLE");
    assertThat(KillPathRepairIT.latchLine(latchDir, id))
        .hasValueSatisfying(l -> assertThat(l).endsWith(" W"));
    // Nothing resurrected: no lease at the halted generation, no dispatch, no provider effect.
    Thread.sleep(5_000);
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.kill_leases where tenant_id = ?"
                    + " and expires_at > clock_timestamp()",
                B2World.TENANT))
        .isEqualTo(0L);
    assertThat(h.dispatcher().dispatch(c.order())).isInstanceOf(DispatchResult.Refused.class);
    assertThat(h.refunds(orders.get(0))).isEmpty();
    // Bounded and idempotent: the restarted supervisor's platform steps ran once.
    assertThat(ops(secondLog, "cut")).isEqualTo(1L);
    assertThat(ops(secondLog, "stop")).isEqualTo(1L);
  }
}
