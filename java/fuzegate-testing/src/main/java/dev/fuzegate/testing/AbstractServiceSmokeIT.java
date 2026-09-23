package dev.fuzegate.testing;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.platform.web.RequestIdFilter;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * Integration smoke tests against real PostgreSQL (Testcontainers), shared by every trusted
 * service. The schema is migrated by the migration role; the service connects as its own runtime
 * role and must never be execution-ready in Phase 1.
 */
@ExtendWith(OutputCaptureExtension.class)
public abstract class AbstractServiceSmokeIT {

  private static final List<String> FORBIDDEN_ACTUATOR_PATHS =
      List.of(
          "/actuator/env",
          "/actuator/beans",
          "/actuator/configprops",
          "/actuator/mappings",
          "/actuator/loggers",
          "/actuator/heapdump",
          "/actuator/threaddump",
          "/actuator/metrics",
          "/actuator/shutdown");

  /** The service's {@code @SpringBootApplication} class. */
  protected abstract Class<?> applicationClass();

  /** The service's own runtime database role. */
  protected abstract DbRole databaseRole();

  private ServiceUnderTest startAgainst(String database) {
    PostgresFixture db = PostgresFixture.shared();
    return ServiceUnderTest.start(
        applicationClass(),
        ServiceUnderTest.baseProperties(
            db.jdbcUrl(database), databaseRole().roleName(), db.password(databaseRole())));
  }

  @Test
  @Tag("AT-FC-03")
  void liveAndReadyAgainstMigratedDatabaseButNotExecutionReady(CapturedOutput output) {
    try (ServiceUnderTest service = startAgainst(PostgresFixture.DATABASE)) {
      assertThat(service.get("/actuator/health/liveness").statusCode()).isEqualTo(200);
      HttpResponse<String> readiness = service.get("/actuator/health/readiness");
      assertThat(readiness.statusCode()).as(readiness.body()).isEqualTo(200);
      HttpResponse<String> execution = service.get("/actuator/health/execution");
      assertThat(execution.statusCode()).isEqualTo(503);
      assertThat(execution.body()).contains("OUT_OF_SERVICE");
      // The aggregate reports the service honestly as not execution-ready.
      assertThat(service.get("/actuator/health").statusCode()).isEqualTo(503);
    }
    assertThat(output.getAll()).doesNotContain(PostgresFixture.shared().password(databaseRole()));
  }

  @Test
  void notReadyWhenRequiredMigrationIsAbsent() {
    try (ServiceUnderTest service = startAgainst(PostgresFixture.UNMIGRATED_DATABASE)) {
      assertThat(service.get("/actuator/health/liveness").statusCode()).isEqualTo(200);
      assertThat(service.get("/actuator/health/readiness").statusCode()).isEqualTo(503);
    }
  }

  @Test
  void requestIdIsEchoedWhenSafeAndReplacedWhenNot() {
    try (ServiceUnderTest service = startAgainst(PostgresFixture.DATABASE)) {
      HttpResponse<String> safe =
          service.get("/actuator/health/liveness", Map.of(RequestIdFilter.HEADER, "smoke-01"));
      assertThat(safe.headers().firstValue(RequestIdFilter.HEADER)).contains("smoke-01");

      HttpResponse<String> unsafe =
          service.get(
              "/actuator/health/liveness", Map.of(RequestIdFilter.HEADER, "bad id {injected}"));
      String replaced = unsafe.headers().firstValue(RequestIdFilter.HEADER).orElseThrow();
      assertThat(replaced).isNotEqualTo("bad id {injected}");
      assertThat(UUID.fromString(replaced)).isNotNull();
    }
  }

  /**
   * AT-MED-03 (Phase 1 part): no application route exists yet — in particular no generic proxy,
   * SQL, shell or MCP passthrough — and only the health actuator endpoint is exposed.
   */
  @Test
  @Tag("AT-MED-03")
  void exposesNoApplicationRoutesAndOnlyTheHealthActuator() {
    try (ServiceUnderTest service = startAgainst(PostgresFixture.DATABASE)) {
      RequestMappingHandlerMapping mapping =
          service
              .context()
              .getBean("requestMappingHandlerMapping", RequestMappingHandlerMapping.class);
      Set<String> patterns =
          mapping.getHandlerMethods().keySet().stream()
              .map(RequestMappingInfo::getPatternValues)
              .flatMap(Set::stream)
              .collect(Collectors.toSet());
      assertThat(patterns).isSubsetOf(Set.of("/error"));

      for (String path : FORBIDDEN_ACTUATOR_PATHS) {
        assertThat(service.get(path).statusCode()).as(path).isEqualTo(404);
      }
      assertThat(service.get("/proxy?url=http://169.254.169.254/").statusCode()).isEqualTo(404);
    }
  }
}
