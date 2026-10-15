package dev.fuzegate.e2e;

import dev.fuzegate.broker.action.BrokerWorkers;
import dev.fuzegate.broker.api.SdkBrokerHost;
import dev.fuzegate.broker.identity.WorkloadAuthenticator;
import dev.fuzegate.broker.policy.AdmissionLimiter;
import dev.fuzegate.broker.read.AccessRecords;
import dev.fuzegate.broker.task.TaskAssignments;
import dev.fuzegate.broker.task.TaskStatuses;
import dev.fuzegate.contracts.action.AgentErrorCode;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.identity.TestIssuers;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.WorkloadIdentity;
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
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * TEST-ONLY Phase 15 world: the Phase 12 reply harness (refund and reply transactions, reads,
 * containment, the real control service with its Phase 13 console gateway enabled), the broker's
 * real controller on {@link SdkBrokerHost}, the SDK client containers, a pinned synthetic workload
 * issuer, raw HTTP, and a console session for trusted human decisions (development IdP, simulated
 * MFA only). The same normalized shape is produced for raw HTTP answers here and by the Python and
 * TypeScript drivers, so channels can be compared.
 */
final class SdkWorld implements AutoCloseable {

  static final String CONSOLE_ORIGIN = "http://localhost:5173";
  static final String WORKLOAD = "wl-support-agent";
  static final JsonMapper JSON = JsonMapper.builder().build();
  static final Set<String> TASK_CODES =
      Set.of(
          "TASK_UNAVAILABLE",
          "TASK_NOT_ACTIVE",
          "TASK_ENVIRONMENT_MISMATCH",
          "TASK_STATE_CHANGED",
          "TASK_SCOPE_VIOLATION",
          "TASK_LIMIT_EXCEEDED");

  final ReplyHarness r;
  final TransactionHarness t;
  final TestIssuers.Pair issuer;
  final SdkBrokerHost host;
  final SdkClients clients;
  final String url;
  final BrokerWorkers workers;
  final List<Map<String, Object>> transcript = new ArrayList<>();
  final dev.fuzegate.platform.metrics.SafeMetrics metrics;
  private final HttpClient http = HttpClient.newHttpClient();

  SdkWorld(String name) throws IOException, SQLException {
    this(name, CONSOLE_ORIGIN);
  }

  SdkWorld(String name, String consoleOrigin) throws IOException, SQLException {
    this(name, consoleOrigin, true);
  }

  /**
   * As above; {@code withClients} false starts no SDK client containers (Phase 16: the bypass suite
   * brings its own harness container, and the SDK containers would only add start-up time).
   */
  SdkWorld(String name, String consoleOrigin, boolean withClients)
      throws IOException, SQLException {
    this(
        name,
        consoleOrigin,
        withClients,
        TestIssuers.workload("wl-p15-k1"),
        new AdmissionLimiter(50, 100, Clock.systemUTC()),
        new dev.fuzegate.platform.capacity.Bulkhead(
            "agent", 32, 32, java.time.Duration.ofMillis(250)),
        new dev.fuzegate.platform.metrics.SafeMetrics());
  }

  /**
   * Phase 17: without SDK clients, with an explicit admission limit, agent capacity partition and
   * metrics registry on the host.
   */
  SdkWorld(
      String name,
      AdmissionLimiter admission,
      dev.fuzegate.platform.capacity.Bulkhead capacity,
      dev.fuzegate.platform.metrics.SafeMetrics metrics)
      throws IOException, SQLException {
    this(
        name,
        CONSOLE_ORIGIN,
        false,
        TestIssuers.workload("wl-p15-k1"),
        admission,
        capacity,
        metrics);
  }

  /**
   * TEST-ONLY local demo (ADR-0021 note): no SDK client containers, and the workload issuer the
   * demo launcher generated, so the launcher mints the agent's tokens outside this process.
   */
  SdkWorld(String name, String consoleOrigin, TestIssuers.Pair workloadIssuer)
      throws IOException, SQLException {
    this(
        name,
        consoleOrigin,
        false,
        workloadIssuer,
        new AdmissionLimiter(50, 100, Clock.systemUTC()),
        new dev.fuzegate.platform.capacity.Bulkhead(
            "agent", 32, 32, java.time.Duration.ofMillis(250)),
        new dev.fuzegate.platform.metrics.SafeMetrics());
  }

  private SdkWorld(
      String name,
      String consoleOrigin,
      boolean withClients,
      TestIssuers.Pair workloadIssuer,
      AdmissionLimiter admission,
      dev.fuzegate.platform.capacity.Bulkhead capacity,
      dev.fuzegate.platform.metrics.SafeMetrics metrics)
      throws IOException, SQLException {
    this.metrics = metrics;
    this.issuer = workloadIssuer;
    this.r = new ReplyHarness(name, Map.of("fuzegate.control.console.origin", consoleOrigin));
    this.t = r.t;
    DataSource broker = t.h.world.dataSource(DbRole.BROKER);
    JdbcTemplate jdbc = new JdbcTemplate(broker);
    this.workers =
        new BrokerWorkers(
            t.transaction,
            Optional.of(r.replies),
            t.stale,
            t.reconciler,
            t.settlement,
            t.store,
            () -> true);
    this.host =
        SdkBrokerHost.start(
            new SdkBrokerHost.Parts(
                new WorkloadAuthenticator(
                    new TokenVerifier(
                        issuer.profile(), issuer.trustRoot(), WorkloadIdentity.CLAIMS),
                    jdbc),
                r.reads,
                new AccessRecords(jdbc),
                admission,
                t.h.runtime,
                t.statuses,
                new TaskStatuses(new TaskAssignments(jdbc), Clock.systemUTC()),
                t.transaction,
                Optional.of(r.replies),
                workers),
            ServiceUnderTest.baseProperties(
                t.h.world.p.db.jdbcUrl(t.h.world.database),
                DbRole.BROKER.roleName(),
                t.h.world.p.db.password(DbRole.BROKER)),
            capacity,
            metrics);
    this.clients = withClients ? SdkClients.start() : null;
    this.url = SdkClients.brokerUrl(host.port());
  }

  /** A fresh 5-minute workload token for {@code run} of the agent workload. */
  String token(String run) {
    return issuer.workloadToken(WORKLOAD, B2World.TENANT, run, Instant.now());
  }

  // ------------------------------------------------------------------------------ raw HTTP

  HttpResponse<String> rawPost(String base, String token, String body) {
    return send(
        HttpRequest.newBuilder(URI.create(base + "/v1/actions"))
            .header("Authorization", "Bearer " + token)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body)));
  }

  HttpResponse<String> rawGet(String base, String token, String path) {
    return send(
        HttpRequest.newBuilder(URI.create(base + path))
            .header("Authorization", "Bearer " + token)
            .GET());
  }

  HttpResponse<String> send(HttpRequest.Builder request) {
    try {
      return http.send(
          request.timeout(Duration.ofSeconds(30)).build(), HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      throw new IllegalStateException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  static Map<String, Object> map(String json) {
    return JSON.readValue(json, new TypeReference<Map<String, Object>>() {});
  }

  static List<Map<String, Object>> list(String json) {
    return JSON.readValue(json, new TypeReference<List<Map<String, Object>>>() {});
  }

  /** JSON text with every object's members sorted, so channels' answers compare exactly. */
  static String canonical(Object value) {
    return JSON.writeValueAsString(sorted(value));
  }

  @SuppressWarnings("unchecked")
  private static Object sorted(Object value) {
    if (value instanceof Map<?, ?> m) {
      Map<String, Object> out = new TreeMap<>();
      ((Map<String, Object>) m).forEach((k, v) -> out.put(k, sorted(v)));
      return out;
    }
    if (value instanceof List<?> l) {
      return l.stream().map(SdkWorld::sorted).toList();
    }
    return value;
  }

  /** The category an SDK assigns to an error answer: by status, refined by the catalogue. */
  static String category(int status, String code) {
    for (AgentErrorCode.Entry e : AgentErrorCode.catalogue()) {
      if (e.status() == status && e.code().equals(code)) {
        return e.category().name();
      }
    }
    return switch (status) {
      case 400 -> "INVALID_REQUEST";
      case 401 -> "UNAUTHENTICATED";
      case 403 -> TASK_CODES.contains(code) ? "TASK" : "DENIED";
      case 404 -> "NOT_FOUND";
      case 409 -> "CONFLICT";
      case 429 -> "RATE_LIMITED";
      case 502, 503 -> "UNAVAILABLE";
      default -> "PROTOCOL";
    };
  }

  /** A raw HTTP answer in the drivers' normalized shape (as parsed JSON, for equal types). */
  @SuppressWarnings("unchecked")
  static Map<String, Object> normalized(HttpResponse<String> response) {
    Map<String, Object> body = map(response.body());
    Map<String, Object> out = new LinkedHashMap<>();
    int status = response.statusCode();
    if (status >= 300) {
      String code = (String) body.get("error_code");
      out.put("kind", "error");
      out.put("category", category(status, code));
      out.put("code", code);
      out.put("status", status);
    } else if ("fuzegate.support-read-result.v1".equals(body.get("schema_version"))) {
      Map<String, Object> result = (Map<String, Object>) body.get("result");
      out.put("kind", "read");
      out.put("task_id", body.get("task_id"));
      out.put("resource_id", result.get("resource_id"));
      out.put(
          "fields",
          new java.util.TreeSet<>(((Map<String, Object>) result.get("fields")).keySet())
              .stream().toList());
    } else if ("fuzegate.assigned-tasks.v1".equals(body.get("schema_version"))) {
      List<Map<String, Object>> tasks = new ArrayList<>();
      for (Map<String, Object> task : (List<Map<String, Object>>) body.get("tasks")) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("task_id", task.get("task_id"));
        item.put("state", task.get("state"));
        item.put("accepts", task.get("accepts_actions"));
        tasks.add(item);
      }
      out.put("kind", "tasks");
      out.put("tasks", tasks);
    } else {
      out.put("kind", "status");
      out.put("state", body.get("state"));
      out.put("release_status", body.get("release_status"));
      out.put("reason_code", body.get("reason_code"));
      out.put("has_result", body.containsKey("result"));
    }
    return map(JSON.writeValueAsString(out));
  }

  // ------------------------------------------------------------------------------ console

  /**
   * A trusted human's console session at the Phase 13 gateway (the API the console UI calls):
   * cookie plus CSRF token from a development-IdP sign-in with simulated MFA.
   */
  final class Console {
    private final String cookie;
    private final String csrf;

    Console(String subject) {
      HttpResponse<String> r =
          t.control.service.post(
              "/console/v1/session",
              new byte[0],
              Map.of(
                  "Authorization",
                  "Bearer " + t.control.idp.token(subject),
                  "Origin",
                  CONSOLE_ORIGIN));
      if (r.statusCode() != 200) {
        throw new IllegalStateException("console sign-in failed: " + r.statusCode());
      }
      String setCookie = r.headers().firstValue("set-cookie").orElseThrow();
      this.cookie = setCookie.substring(setCookie.indexOf('=') + 1, setCookie.indexOf(';'));
      this.csrf = (String) map(r.body()).get("csrf_token");
    }

    HttpResponse<String> get(String path) {
      return t.control.service.get(path, Map.of("Cookie", "__Host-fuzegate-console=" + cookie));
    }

    HttpResponse<String> send(String path, String body) {
      return t.control.service.post(
          path,
          body.getBytes(StandardCharsets.UTF_8),
          Map.of(
              "Cookie",
              "__Host-fuzegate-console=" + cookie,
              "Origin",
              CONSOLE_ORIGIN,
              "X-FuzeGate-CSRF",
              csrf));
    }

    /** Decides the action's open request exactly as shown (typed confirmation values given). */
    @SuppressWarnings("unchecked")
    HttpResponse<String> decide(ActionId action, String decision, Map<String, String> typed)
        throws SQLException {
      String approvalId = t.store.latestApproval(action).orElseThrow().approvalId();
      HttpResponse<String> view = get("/console/v1/approvals/" + approvalId);
      if (view.statusCode() != 200) {
        return view;
      }
      Map<String, Object> approval = (Map<String, Object>) map(view.body()).get("approval");
      // Type exactly the fields the trusted preview asks for, as a human reading it would.
      java.util.regex.Matcher listed =
          java.util.regex.Pattern.compile("\"typed_confirmation\":\\[([^\\]]*)\\]")
              .matcher(view.body());
      String asked = listed.find() ? listed.group(1) : "";
      Map<String, String> answer = new TreeMap<>();
      typed.forEach(
          (field, value) -> {
            if (asked.contains("\"" + field + "\"")) {
              answer.put(field, value);
            }
          });
      String body =
          JSON.writeValueAsString(
              Map.of(
                  "decision",
                  decision,
                  "preview_digest",
                  approval.get("trusted_preview_digest"),
                  "confirmation",
                  answer));
      return send("/console/v1/approvals/" + approvalId + "/decision", body);
    }
  }

  Console alice() {
    return new Console(ControlPlane.ALICE_SUBJECT);
  }

  /**
   * A second refund approver (Bob), for amounts under dual control (above 50.00 in the pilot
   * policy): an active principal with the ACTION_APPROVER role, mapped to the development IdP.
   */
  Console bob() throws SQLException {
    w().owner(
            "insert into fuzegate.principals (tenant_id, principal_id, status)"
                + " values (?, 'user-bob', 'ACTIVE') on conflict do nothing",
            B2World.TENANT);
    w().owner(
            "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
                + " values (?, 'idp-bob', ?, 'user-bob', 'ACTIVE') on conflict do nothing",
            t.control.idp.issuer(),
            B2World.TENANT);
    w().owner(
            "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
                + " values (?, 'user-bob', 'ACTION_APPROVER', 'refund.create') on conflict do nothing",
            B2World.TENANT);
    return new Console("idp-bob");
  }

  private B2World w() {
    return t.h.world;
  }

  // ------------------------------------------------------------------------------ transcript

  void record(String actor, String step, Object detail) {
    Map<String, Object> entry = new LinkedHashMap<>();
    entry.put("n", transcript.size() + 1);
    entry.put("actor", actor);
    entry.put("step", step);
    entry.put("detail", detail);
    transcript.add(entry);
  }

  void writeTranscript(String name, Map<String, Object> header) throws IOException {
    Path dir = SdkClients.repository().resolve(".local/phase15");
    Files.createDirectories(dir);
    Map<String, Object> doc = new LinkedHashMap<>(header);
    doc.put("steps", transcript);
    Files.writeString(
        dir.resolve(name + ".json"),
        JSON.writerWithDefaultPrettyPrinter().writeValueAsString(doc),
        StandardCharsets.UTF_8);
  }

  @Override
  public void close() throws IOException {
    if (clients != null) {
      clients.close();
    }
    host.close();
    r.close();
  }
}
