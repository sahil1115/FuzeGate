package dev.fuzegate.e2e;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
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
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/**
 * TEST-ONLY cell of real supervisor services, each in its OWN JVM ({@link SupervisorProcess}) with
 * a {@link SyntheticActuator} log as the platform oracle, over a {@link DispatchHarness} database
 * with registered operators: {@code alice-oncall} (kill), {@code bob-lead} (recover) and the
 * revoked {@code mallory}. Also a TEST-ONLY lock observer ({@code pg_read_all_stats}) so tests can
 * prove that two database calls really overlapped.
 */
final class SupervisorCell implements AutoCloseable {

  static final String OPERATOR_ISSUER = "https://operators.cell.test";
  static final String KILLS = "/v1/admin/kills";
  static final String RECOVERIES = "/v1/admin/recoveries";
  private static final String OBSERVER = "k3_lock_observer";

  final DispatchHarness h;
  private final ECKey operatorKey = SigningKeys.generate("op-cell-k1");
  private final TokenIssuer operators = new TokenIssuer(operatorKey, OPERATOR_ISSUER);
  private final HttpClient http =
      HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
  private final List<Child> children = new ArrayList<>();
  private final Path trust;
  private final String observerPassword = UUID.randomUUID().toString();

  /** A supervisor in its own JVM. */
  record Child(Process process, int port, String instance) implements AutoCloseable {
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
  }

  SupervisorCell(String name, Path dir) throws Exception {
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
    h.world.p.db.administer(
        "do $$ begin if not exists (select 1 from pg_roles where rolname = '"
            + OBSERVER
            + "') then create role "
            + OBSERVER
            + " login; end if; end $$");
    h.world.p.db.administer("alter role " + OBSERVER + " password '" + observerPassword + "'");
    h.world.p.db.administer("grant pg_read_all_stats to " + OBSERVER);
    h.world.p.db.administer("grant connect on database " + h.world.database + " to " + OBSERVER);
  }

  /** Starts a supervisor JVM; its whole output goes to a retained log under target/b2-evidence. */
  Child supervisor(String instance, Path latchDir, Path actuatorLog) throws Exception {
    return supervisor(instance, latchDir, actuatorLog, false);
  }

  /** A supervisor JVM whose synthetic platform is unavailable when {@code platformDown}. */
  Child supervisor(String instance, Path latchDir, Path actuatorLog, boolean platformDown)
      throws Exception {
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
    builder.environment().put(SyntheticActuator.UNREACHABLE_ENV, Boolean.toString(platformDown));
    builder.redirectErrorStream(true);
    builder.redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile()));
    Process process = builder.start();
    Instant deadline = Instant.now().plusSeconds(120);
    while (Instant.now().isBefore(deadline) && process.isAlive()) {
      for (String line : Files.readAllLines(log, StandardCharsets.UTF_8)) {
        if (line.startsWith("READY ")) {
          Child c = new Child(process, Integer.parseInt(line.substring(6).strip()), instance);
          children.add(c);
          return c;
        }
      }
      Thread.sleep(200);
    }
    process.destroyForcibly();
    throw new IOException("supervisor child did not start; see " + log);
  }

  /** An operator token for exactly this request. */
  String token(String subject, String method, String path, String body) {
    return OperatorTokens.issue(
        operators, subject, method, path, body.getBytes(StandardCharsets.UTF_8), Instant.now());
  }

  HttpResponse<String> send(Child c, String method, String path, String body, String token)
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

  HttpResponse<String> report(Child c, String killId, String subject) throws Exception {
    String path = KILLS + "/" + killId;
    return send(c, "GET", path, null, token(subject, "GET", path, ""));
  }

  static String tenantKill(String tenant) {
    return "{\"tenant_id\":\""
        + tenant
        + "\",\"reason_code\":\"OPERATOR_HALT\",\"confirm_scope\":\"TENANT:"
        + tenant
        + "\"}";
  }

  static String recovery(String tenant, long expectedGeneration) {
    return "{\"tenant_id\":\""
        + tenant
        + "\",\"expected_generation\":"
        + expectedGeneration
        + ",\"reason_code\":\"INCIDENT_CLOSED\",\"confirm_scope\":\"TENANT:"
        + tenant
        + "\"}";
  }

  static JsonObject json(HttpResponse<String> r) {
    return StrictJsonParser.parseObject(
        r.body().getBytes(StandardCharsets.UTF_8), ParseLimits.TRUSTED_RECORD);
  }

  static String text(JsonObject o, String name) {
    return o.get(name).map(v -> ((JsonString) v).value()).orElse("");
  }

  /** The operations recorded in a synthetic-actuator log for a tenant ({@code cut}, ...). */
  static long ops(Path log, String op, String tenant) throws IOException {
    return SyntheticActuator.read(log).stream().filter((op + " " + tenant)::equals).count();
  }

  long leasesHeldBy(String holder) throws Exception {
    return (Long)
        h.world.single("select count(*) from fuzegate.kill_leases where holder = ?", holder);
  }

  /** Backends of {@code role} blocked on a lock inside a statement matching {@code like}. */
  long lockWaiters(String role, String like) throws SQLException {
    try (Connection c =
            java.sql.DriverManager.getConnection(
                h.world.p.db.jdbcUrl(h.world.database), OBSERVER, observerPassword);
        PreparedStatement s =
            c.prepareStatement(
                "select count(*) from pg_stat_activity where datname = current_database()"
                    + " and usename = ? and wait_event_type = 'Lock' and query like ?")) {
      s.setString(1, role);
      s.setString(2, like);
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getLong(1);
      }
    }
  }

  void supervisorDatabase(boolean available) throws Exception {
    if (available) {
      h.world.p.db.administer("alter role fuzegate_supervisor login");
    } else {
      h.world.p.db.administer("alter role fuzegate_supervisor nologin");
      h.world.p.db.administer(
          "select pg_terminate_backend(pid) from pg_stat_activity"
              + " where usename = 'fuzegate_supervisor'");
    }
  }

  /** The kill-state view of {@code c} (its latch and the database), as an authorized operator. */
  JsonObject killState(Child c, String tenant) throws Exception {
    String path = "/v1/admin/tenants/" + tenant + "/kill-state";
    HttpResponse<String> r = send(c, "GET", path, null, token("alice-oncall", "GET", path, ""));
    if (r.statusCode() != 200) {
      throw new IOException("kill-state " + r.statusCode() + " " + r.body());
    }
    return json(r);
  }

  /**
   * TEST-ONLY fault: with {@code available} false, the supervisor role loses read access to the
   * {@code detail} column of {@code containment_events} only. The recovery-evidence read (which
   * needs the recovery event's detail) then fails, while the kill, lease, revocation and recording
   * functions (definer-owned) and the supervisor's other reads keep working.
   */
  void recoveryEvidence(boolean available) throws SQLException {
    recoveryEvidence(h, available);
  }

  static void recoveryEvidence(DispatchHarness h, boolean available) throws SQLException {
    if (available) {
      h.world.owner("grant select on fuzegate.containment_events to fuzegate_supervisor");
    } else {
      h.world.owner("revoke select on fuzegate.containment_events from fuzegate_supervisor");
      h.world.owner(
          "grant select (tenant_id, seq, event_id, kill_id, kind, scope, scope_id,"
              + " kill_generation, actor, actor_type, reason_code, prev_hash, record_hash, body,"
              + " recorded_at, evidence_mirrored_at) on fuzegate.containment_events"
              + " to fuzegate_supervisor");
    }
  }

  @Override
  public void close() throws IOException, SQLException {
    try {
      for (Child c : children) {
        c.close();
      }
      h.world.p.db.administer("alter role fuzegate_supervisor login");
    } finally {
      h.close();
    }
  }
}
