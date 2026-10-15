package dev.fuzegate.control;

import static dev.fuzegate.control.ControlWorld.OTHER_TENANT;
import static dev.fuzegate.control.ControlWorld.TENANT;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.domain.task.admin.TaskDraftProposal;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.domain.task.admin.TaskTemplate;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.WorkflowTokens;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.DevIdentityProvider;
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
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * TEST-ONLY fixture for workflow task instantiation: one disposable database, a registered
 * template, two trusted workflows in {@code tenant-acme} and one in {@code tenant-beta}, and
 * control services either in this JVM or in separate JVMs ({@link ControlProcess}).
 */
final class WorkflowHarness implements AutoCloseable {
  static final String PATH = "/control/v1/workflow/task-instances";
  static final String WF_A = "wf-ticket-triage";
  static final String WF_B = "wf-billing-sync";
  static final String WF_OTHER = "wf-beta-triage";

  private static final ECKey KEY = SigningKeys.generate("wf-idem-k1");
  private static final TokenIssuer WORKFLOWS = new TokenIssuer(KEY, "https://workflows-idem.test");
  static final String APPROVAL_PATH = "/internal/v1/approval-requests";
  private static final ECKey BROKER_KEY = SigningKeys.generate("broker-idem-k1");
  private static final TokenIssuer BROKERS =
      new TokenIssuer(BROKER_KEY, "https://broker-service-idem.test");

  final ControlWorld world;
  final DevIdentityProvider idp = new DevIdentityProvider();
  final TaskTemplate template = TaskFixture.template(new TenantId(TENANT));
  final TaskTemplate otherTemplate = TaskFixture.template(new TenantId(OTHER_TENANT));
  private final Map<String, String> properties;
  private final Path propertiesFile;
  private final HttpClient http =
      HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

  WorkflowHarness(String name) throws Exception {
    world = new ControlWorld(name);
    world.template(template);
    world.template(otherTemplate);
    world.workflow(TENANT, WF_A, template);
    world.workflow(TENANT, WF_B, template);
    world.workflow(OTHER_TENANT, WF_OTHER, otherTemplate);
    Path dir = Files.createTempDirectory("fg-wf-idem");
    Path key = dir.resolve("grant-key.json");
    Files.writeString(key, GrantKeys.signerDocument("grant-test-k1", world.grantKeys.getPrivate()));
    Path trust = dir.resolve("workflow-trust.json");
    Files.writeString(trust, SigningKeys.publicJwkSet(KEY));
    Path brokerTrust = dir.resolve("broker-service-trust.json");
    Files.writeString(brokerTrust, SigningKeys.publicJwkSet(BROKER_KEY));
    properties =
        ServiceUnderTest.baseProperties(
            world.db.jdbcUrl(world.database),
            DbRole.CONTROL.roleName(),
            world.db.password(DbRole.CONTROL));
    properties.put("fuzegate.control.human-issuer", idp.issuer());
    properties.put("fuzegate.control.human-audience", "fuzegate-control");
    properties.put("fuzegate.control.human-mfa-amr", "mfa");
    properties.put("fuzegate.control.human-max-auth-age", "PT10M");
    properties.put("fuzegate.control.human-development-idp", "true");
    properties.put("fuzegate.control.grant-signing-key-file", key.toString());
    properties.put("fuzegate.control.expansion-delay", "PT0S");
    properties.put("fuzegate.control.workflow-issuer", "https://workflows-idem.test");
    properties.put("fuzegate.control.workflow-trust-root-file", trust.toString());
    properties.put("fuzegate.control.broker-service-issuer", "https://broker-service-idem.test");
    properties.put("fuzegate.control.broker-service-trust-root-file", brokerTrust.toString());
    StringBuilder text = new StringBuilder();
    // Child JVMs only: connection-pool diagnostics in their retained logs.
    text.append("logging.level.com.zaxxer.hikari=DEBUG").append('\n');
    for (Map.Entry<String, String> e : properties.entrySet()) {
      if (!e.getKey().equals("spring.datasource.password")) {
        text.append(e.getKey()).append('=').append(e.getValue()).append('\n');
      }
    }
    propertiesFile = dir.resolve("control.properties");
    Files.writeString(propertiesFile, text.toString());
  }

  /** A control service in this JVM. */
  ServiceUnderTest inProcess() {
    return ServiceUnderTest.start(ControlApplication.class, properties);
  }

  /** A control service in its own JVM. */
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

  /**
   * A control service in its own JVM. Its whole output goes to a new, uniquely named log under
   * {@code target/b2-evidence/control-children/}, which the campaign archive retains.
   */
  Child child() throws IOException {
    Path logs = Path.of("target", "b2-evidence", "control-children");
    Files.createDirectories(logs);
    Path log =
        Files.createFile(
            logs.resolve(
                "control-" + ProcessHandle.current().pid() + "-" + System.nanoTime() + ".log"));
    ProcessBuilder builder =
        new ProcessBuilder(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-cp",
            System.getProperty("java.class.path"),
            ControlProcess.class.getName(),
            propertiesFile.toString());
    builder.environment().put(ControlProcess.PASSWORD_ENV, world.db.password(DbRole.CONTROL));
    builder.redirectErrorStream(true);
    builder.redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile()));
    Process process = builder.start();
    Instant deadline = Instant.now().plusSeconds(120);
    while (Instant.now().isBefore(deadline) && process.isAlive()) {
      for (String line : Files.readAllLines(log, StandardCharsets.UTF_8)) {
        if (line.startsWith("READY ")) {
          return new Child(process, Integer.parseInt(line.substring(6).strip()));
        }
      }
      try {
        Thread.sleep(200);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        break;
      }
    }
    process.destroyForcibly();
    throw new IOException("control child did not start; see " + log);
  }

  /** A request body; {@code key} may be null to send no idempotency key. */
  String body(String key, String initiator, String order) {
    return body(key, initiator, order, TaskFixture.WORKLOAD);
  }

  /** A request body bound to a given registered workload. */
  String body(String key, String initiator, String order, WorkloadId workload) {
    TaskDraftProposal d =
        new TaskDraftProposal(
            template.id(),
            template.version(),
            "Refund order " + order,
            List.of(Operation.REFUND_CREATE),
            Optional.of(Environment.SANDBOX),
            List.of(ResourceScope.exact(ResourceKind.ORDER, order)),
            List.of(),
            Optional.of(
                new DestinationRules(List.of(DestinationClass.PAYMENT_PROVIDER), List.of())),
            Optional.of(TaskFixture.ceilings(2_000, 2_000, 1)),
            Optional.of(3_600L),
            List.of(new WorkloadBinding(workload, Optional.empty())),
            List.of());
    var b = JsonObject.builder();
    if (key != null) {
      b.put("idempotency_key", key);
    }
    return CanonicalJson.string(
        b.put("initiating_principal", initiator).put("draft", d.toJson()).build());
  }

  /** Posts with a fresh, single-use workflow token bound to this exact body. */
  HttpResponse<String> post(int port, String workflowId, String tenant, String body)
      throws IOException, InterruptedException {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    String token = WorkflowTokens.issue(WORKFLOWS, workflowId, tenant, bytes, Instant.now());
    return postWithToken(port, token, body);
  }

  HttpResponse<String> postWithToken(int port, String token, String body)
      throws IOException, InterruptedException {
    HttpRequest request =
        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + PATH))
            .timeout(Duration.ofSeconds(30))
            .header("Content-Type", "application/json")
            .header("Authorization", "Bearer " + token)
            .POST(HttpRequest.BodyPublishers.ofByteArray(body.getBytes(StandardCharsets.UTF_8)))
            .build();
    return http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
  }

  /** A fresh broker-to-control service token bound to {@code body}. */
  static String brokerToken(String body) {
    return ServiceTokens.issue(
        BROKERS,
        TokenProfile.controlService(BROKERS.issuer()),
        body.getBytes(StandardCharsets.UTF_8),
        Instant.now());
  }

  /** Posts to the internal approval-opening route with a given broker token. */
  HttpResponse<String> postApproval(int port, String token, String body)
      throws IOException, InterruptedException {
    HttpRequest request =
        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + APPROVAL_PATH))
            .timeout(Duration.ofSeconds(30))
            .header("Content-Type", "application/json")
            .header("Authorization", "Bearer " + token)
            .POST(HttpRequest.BodyPublishers.ofByteArray(body.getBytes(StandardCharsets.UTF_8)))
            .build();
    return http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
  }

  static String token(String workflowId, String tenant, String body) {
    return WorkflowTokens.issue(
        WORKFLOWS, workflowId, tenant, body.getBytes(StandardCharsets.UTF_8), Instant.now());
  }

  long tasks(String tenant) throws SQLException {
    return world.count("select count(*) from fuzegate.tasks where tenant_id = ?", tenant);
  }

  @Override
  public void close() {
    idp.close();
  }
}
