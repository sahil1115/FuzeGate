package dev.fuzegate.executor;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantSigning;
import dev.fuzegate.testing.AbstractServiceSmokeIT;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import dev.fuzegate.testing.ServiceUnderTest;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ExecutorServiceIT extends AbstractServiceSmokeIT {

  @Override
  protected Class<?> applicationClass() {
    return ExecutorApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.EXECUTOR;
  }

  @Override
  protected Set<String> expectedRoutes() {
    return Set.of(
        "/error",
        "/internal/v1/support-read",
        "/internal/v1/dispatch",
        "/internal/v1/refund-resolution",
        "/internal/v1/refund-lookup",
        // Phase 12: the read-only reply services (off unless the reply path is configured).
        "/internal/v1/reply-resolution",
        "/internal/v1/reply-lookup",
        // Phase 11: the supervisor's containment routes (its own token; off unless configured).
        "/internal/v1/containment/job-cancellation",
        "/internal/v1/containment/credential-rotation");
  }

  /**
   * Phase 8 keeps sensitive dispatch disabled in every running service: with the dispatch path
   * fully configured and a valid broker service token bound to the body, the route still answers
   * 503 DISPATCH_DISABLED, because the platform dispatch guard is closed (durable intent, kill
   * state and data release are not implemented yet). Without configuration it answers the same.
   */
  @Test
  @Tag("AT-MED-01")
  @Tag("AT-FC-03")
  void theDispatchRouteRefusesWhileThePlatformGuardIsClosed(@TempDir Path dir) throws IOException {
    PostgresFixture db = PostgresFixture.shared();
    ECKey brokerKey = SigningKeys.generate("svc-p8-it");
    String issuer = "https://broker.p8.test";
    Path serviceTrust = write(dir, "svc.jwks.json", SigningKeys.publicJwkSet(brokerKey));
    Path grantTrust =
        write(
            dir,
            "grant-trust.json",
            GrantKeys.trustDocument(Map.of("k1", GrantSigning.generate().getPublic())));
    Path credential = write(dir, "provider.key", "synthetic-provider-key-0123456789abcdef");
    Map<String, String> properties =
        new HashMap<>(
            ServiceUnderTest.baseProperties(
                db.jdbcUrl(PostgresFixture.DATABASE),
                DbRole.EXECUTOR.roleName(),
                db.password(DbRole.EXECUTOR)));
    properties.put("fuzegate.executor.service-issuer", issuer);
    properties.put("fuzegate.executor.service-trust-root-file", serviceTrust.toString());
    properties.put("fuzegate.executor.provider-base-url", "http://127.0.0.1:9");
    properties.put("fuzegate.executor.provider-private-ranges", "127.0.0.1/32");
    properties.put("fuzegate.executor.provider-credential-file", credential.toString());
    properties.put("fuzegate.executor.dispatch.executor-id", "executor-refunds-01");
    properties.put("fuzegate.executor.dispatch.grant-trust-file", grantTrust.toString());
    properties.put("fuzegate.executor.dispatch.payments-base-url", "http://127.0.0.1:9");
    properties.put("fuzegate.executor.dispatch.payments-private-ranges", "127.0.0.1/32");
    byte[] body =
        "{\"schema_version\":\"fuzegate.dispatch-order.v1\"}".getBytes(StandardCharsets.UTF_8);
    String token = ServiceTokens.issue(new TokenIssuer(brokerKey, issuer), body, Instant.now());
    try (ServiceUnderTest service = ServiceUnderTest.start(ExecutorApplication.class, properties)) {
      HttpResponse<String> answer =
          service.post("/internal/v1/dispatch", body, Map.of("Authorization", "Bearer " + token));
      assertThat(answer.statusCode()).isEqualTo(503);
      assertThat(answer.body())
          .contains("DISPATCH_DISABLED")
          .doesNotContain("synthetic-provider-key");
    }
    try (ServiceUnderTest unconfigured =
        ServiceUnderTest.start(
            ExecutorApplication.class,
            ServiceUnderTest.baseProperties(
                db.jdbcUrl(PostgresFixture.DATABASE),
                DbRole.EXECUTOR.roleName(),
                db.password(DbRole.EXECUTOR)))) {
      HttpResponse<String> answer = unconfigured.post("/internal/v1/dispatch", body, Map.of());
      assertThat(answer.statusCode()).isEqualTo(503);
      assertThat(answer.body()).contains("DISPATCH_DISABLED");
    }
  }

  private static Path write(Path dir, String name, String content) throws IOException {
    return Files.writeString(dir.resolve(name), content, StandardCharsets.UTF_8);
  }
}
