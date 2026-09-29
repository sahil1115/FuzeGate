package dev.fuzegate.e2e;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.broker.BrokerApplication;
import dev.fuzegate.devtools.DevFixtures;
import dev.fuzegate.devtools.DevFixtures.SyntheticRun;
import dev.fuzegate.executor.ExecutorApplication;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TestIssuers;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.WorkloadIdentity;
import dev.fuzegate.provider.ProviderApplication;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import dev.fuzegate.testing.ServiceUnderTest;
import dev.fuzegate.testing.TestSecrets;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * One JVM-wide running pipeline: the synthetic provider (own database, own credentials), the
 * credential-owning executor and the broker, each started as a real Spring Boot application on a
 * random port against real PostgreSQL, with synthetic issuer keys and dev-only task records.
 */
final class Pipeline {

  static final String WORKLOAD_ISSUER = TestIssuers.WORKLOAD_ISSUER;
  static final String SERVICE_ISSUER = TestIssuers.SERVICE_ISSUER;
  static final String PROVIDER_RANGE = "127.0.0.1/32";

  private static Pipeline shared;

  final PostgresFixture db = PostgresFixture.shared();
  final TokenIssuer workloadIssuer;
  final TokenIssuer serviceIssuer;
  final String executorProviderKey = TestSecrets.randomSecret();
  final String auditKey = TestSecrets.randomSecret();
  final ServiceUnderTest provider;
  final ServiceUnderTest executor;
  final ServiceUnderTest broker;
  final PolicyFiles policy;
  private final Path workloadTrust;
  private final Path serviceSigning;
  private final HttpClient http = HttpClient.newHttpClient();
  private final JsonMapper json = JsonMapper.builder().build();
  private final java.util.Set<String> leasedDatabases =
      java.util.concurrent.ConcurrentHashMap.newKeySet();
  private final java.util.concurrent.ScheduledExecutorService leaseTicks =
      java.util.concurrent.Executors.newSingleThreadScheduledExecutor(
          r -> {
            Thread thread = new Thread(r, "read-test-kill-lease");
            thread.setDaemon(true);
            return thread;
          });

  private Pipeline() throws IOException, SQLException {
    Path dir = Files.createTempDirectory("fuzegate-e2e");
    ECKey workloadKey = SigningKeys.generate("wl-e2e-1");
    ECKey serviceKey = SigningKeys.generate("svc-e2e-1");
    workloadIssuer = new TokenIssuer(workloadKey, WORKLOAD_ISSUER);
    serviceIssuer = new TokenIssuer(serviceKey, SERVICE_ISSUER);
    workloadTrust = write(dir, "workload.jwks.json", SigningKeys.publicJwkSet(workloadKey));
    Path serviceTrust = write(dir, "service.jwks.json", SigningKeys.publicJwkSet(serviceKey));
    serviceSigning = write(dir, "service.private.jwk", SigningKeys.privateJwk(serviceKey));
    policy = new PolicyFiles(dir);
    Map<String, byte[]> baselines = new java.util.HashMap<>();
    for (dev.fuzegate.policy.bundle.PolicyBundle bundle : PolicyFiles.baselines()) {
      baselines.put(bundle.bundleId() + ".json", policy.reviewed(bundle).toBytes());
    }
    Path bundles = policy.directory("bundles", baselines);
    Path providerCredential = write(dir, "provider.key", executorProviderKey);

    try (Connection migrator = db.connect(DbRole.MIGRATOR, PostgresFixture.DATABASE)) {
      DevFixtures.provision(migrator, Instant.now());
    }
    leaseFixture(PostgresFixture.DATABASE);
    var _ =
        leaseTicks.scheduleWithFixedDelay(
            () -> {
              for (String database : leasedDatabases) {
                try {
                  renewFixtureLease(database);
                } catch (SQLException | RuntimeException e) {
                  // Retry next tick; an expired lease denies. Never bypass the response gate.
                }
              }
            },
            5,
            5,
            java.util.concurrent.TimeUnit.SECONDS);

    String providerPassword = db.providerPassword();
    provider =
        ServiceUnderTest.start(
            ProviderApplication.class,
            Map.of(
                "server.port",
                "0",
                "spring.datasource.url",
                db.jdbcUrl(PostgresFixture.PROVIDER_DATABASE),
                "spring.datasource.username",
                PostgresFixture.PROVIDER_ROLE,
                "spring.datasource.password",
                providerPassword,
                "provider.executor-key-sha256",
                sha256(executorProviderKey),
                "provider.audit-key-sha256",
                sha256(auditKey)));

    Map<String, String> executorProperties =
        new java.util.HashMap<>(
            ServiceUnderTest.baseProperties(
                db.jdbcUrl(PostgresFixture.DATABASE),
                DbRole.EXECUTOR.roleName(),
                db.password(DbRole.EXECUTOR)));
    executorProperties.put("fuzegate.executor.service-issuer", SERVICE_ISSUER);
    executorProperties.put("fuzegate.executor.service-trust-root-file", serviceTrust.toString());
    executorProperties.put("fuzegate.executor.provider-base-url", provider.baseUrl());
    // The provider is a registered private service on loopback (ADR-0010).
    executorProperties.put("fuzegate.executor.provider-private-ranges", PROVIDER_RANGE);
    executorProperties.put(
        "fuzegate.executor.provider-credential-file", providerCredential.toString());
    executor = ServiceUnderTest.start(ExecutorApplication.class, executorProperties);

    broker = startBroker(PostgresFixture.DATABASE, bundles, Map.of());
  }

  /** TEST-ONLY supervisor leases for explicitly registered HTTP read fixture databases. */
  void leaseFixture(String database) throws SQLException {
    renewFixtureLease(database);
    leasedDatabases.add(database);
  }

  private void renewFixtureLease(String database) throws SQLException {
    try (Connection connection = db.connect(DbRole.SUPERVISOR, database);
        var statement =
            connection.prepareStatement(
                "select fuzegate.renew_kill_leases('read-test-lease-fixture', 120, array[]::text[])")) {
      statement.execute();
    }
  }

  /**
   * Starts a broker against the given database and signed-bundle directory, sharing this pipeline's
   * identities, executor and provider.
   */
  ServiceUnderTest startBroker(String database, Path bundleDirectory, Map<String, String> extra) {
    Map<String, String> brokerProperties =
        new java.util.HashMap<>(
            ServiceUnderTest.baseProperties(
                db.jdbcUrl(database), DbRole.BROKER.roleName(), db.password(DbRole.BROKER)));
    brokerProperties.put("fuzegate.broker.workload-issuer", WORKLOAD_ISSUER);
    brokerProperties.put("fuzegate.broker.workload-trust-root-file", workloadTrust.toString());
    brokerProperties.put("fuzegate.broker.service-issuer", SERVICE_ISSUER);
    brokerProperties.put("fuzegate.broker.service-signing-key-file", serviceSigning.toString());
    brokerProperties.put("fuzegate.broker.executor-base-url", executor.baseUrl());
    brokerProperties.putAll(policy.brokerProperties(bundleDirectory));
    brokerProperties.putAll(extra);
    return ServiceUnderTest.start(BrokerApplication.class, brokerProperties);
  }

  HttpResponse<String> propose(ServiceUnderTest target, String token, String proposalJson) {
    return target.post(
        "/v1/actions",
        proposalJson.getBytes(StandardCharsets.UTF_8),
        token == null ? Map.of() : Map.of("Authorization", "Bearer " + token));
  }

  static synchronized Pipeline shared() {
    if (shared == null) {
      try {
        shared = new Pipeline();
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      } catch (SQLException e) {
        throw new IllegalStateException(e);
      }
    }
    return shared;
  }

  /** A valid workload token for a synthetic run, from the pinned synthetic issuer. */
  String token(SyntheticRun run) {
    return workloadIssuer.issue(
        TokenProfile.workload(WORKLOAD_ISSUER),
        run.workload(),
        Duration.ofMinutes(5),
        Map.of(
            WorkloadIdentity.CLAIM_TENANT, run.tenant().value(),
            WorkloadIdentity.CLAIM_RUN, run.run()),
        Instant.now());
  }

  HttpResponse<String> propose(String token, String proposalJson) {
    return broker.post(
        "/v1/actions",
        proposalJson.getBytes(StandardCharsets.UTF_8),
        token == null ? Map.of() : Map.of("Authorization", "Bearer " + token));
  }

  /** Every provider access-log entry, read with the separate audit key (independent oracle). */
  List<Map<String, Object>> providerLog() {
    return audit("/provider/v1/audit/access-log");
  }

  List<Map<String, Object>> providerRefunds() {
    return audit("/provider/v1/audit/refunds");
  }

  long providerAccesses(String resourceId) {
    return providerLog().stream().filter(e -> resourceId.equals(e.get("resource_id"))).count();
  }

  /**
   * TEST-ONLY provider back office (Phase 10): completes or fails an asynchronous refund job, with
   * the separate audit key. Returns the provider's status code.
   */
  int settleProviderJob(String jobId, boolean complete) {
    HttpRequest request =
        HttpRequest.newBuilder(
                URI.create(
                    provider.baseUrl()
                        + "/provider/v1/audit/jobs/"
                        + jobId
                        + (complete ? "/complete" : "/fail")))
            .header("Authorization", "Bearer " + auditKey)
            .POST(HttpRequest.BodyPublishers.noBody())
            .build();
    try {
      return http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  private List<Map<String, Object>> audit(String path) {
    HttpRequest request =
        HttpRequest.newBuilder(URI.create(provider.baseUrl() + path))
            .header("Authorization", "Bearer " + auditKey)
            .GET()
            .build();
    try {
      HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
      if (response.statusCode() != 200) {
        throw new IllegalStateException("provider audit API returned " + response.statusCode());
      }
      return json.readValue(response.body(), new TypeReference<List<Map<String, Object>>>() {});
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  Map<String, Object> parse(String body) {
    return json.readValue(body, new TypeReference<Map<String, Object>>() {});
  }

  static String proposal(String taskRef, String member, String resource, String... fields) {
    StringBuilder f = new StringBuilder();
    for (int i = 0; i < fields.length; i++) {
      f.append(i == 0 ? "" : ",").append('"').append(fields[i]).append('"');
    }
    return "{\"schema_version\":\"fuzegate.action-proposal.v1\",\"action\":\"support.read\","
        + "\"request_id\":\"req-"
        + java.util.UUID.randomUUID()
        + "\",\"idempotency_key\":\"idem-"
        + java.util.UUID.randomUUID()
        + "\","
        + (taskRef == null ? "" : "\"task_ref\":\"" + taskRef + "\",")
        + "\"arguments\":{\""
        + member
        + "\":\""
        + resource
        + "\",\"fields\":["
        + f
        + "]}}";
  }

  private static Path write(Path dir, String name, String content) throws IOException {
    return Files.writeString(dir.resolve(name), content, StandardCharsets.UTF_8);
  }

  static String sha256(String value) {
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
