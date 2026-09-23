package dev.fuzegate.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

/**
 * Startup/configuration smoke tests shared by every trusted service. They need no Docker: the
 * database URL points at a closed local port, which also proves liveness and readiness differ.
 *
 * <p>AT-FC-03: incomplete or unsafe security configuration never yields a running, execution-ready
 * service; secrets never appear in failure output.
 */
@Tag("AT-FC-03")
@ExtendWith(OutputCaptureExtension.class)
public abstract class AbstractServiceConfigurationTest {

  private static final String UNREACHABLE_DB = "jdbc:postgresql://127.0.0.1:1/fuzegate";

  /** The service's {@code @SpringBootApplication} class. */
  protected abstract Class<?> applicationClass();

  /** The service's own runtime database role. */
  protected abstract DbRole databaseRole();

  private Map<String, String> validProperties(String password) {
    return new LinkedHashMap<>(
        ServiceUnderTest.baseProperties(UNREACHABLE_DB, databaseRole().roleName(), password));
  }

  @Test
  void startsLiveButNotReadyAndNeverExecutionReadyWithoutDatabase(CapturedOutput output) {
    String password = TestSecrets.randomSecret();
    try (ServiceUnderTest service =
        ServiceUnderTest.start(applicationClass(), validProperties(password))) {
      assertThat(service.get("/actuator/health/liveness").statusCode()).isEqualTo(200);
      assertThat(service.get("/actuator/health/readiness").statusCode()).isEqualTo(503);
      HttpResponse<String> execution = service.get("/actuator/health/execution");
      assertThat(execution.statusCode()).isEqualTo(503);
      assertThat(execution.body()).contains("OUT_OF_SERVICE");
    }
    assertThat(output.getAll()).doesNotContain(password);
  }

  @Test
  void refusesMissingEnvironment(CapturedOutput output) {
    String password = TestSecrets.randomSecret();
    Map<String, String> properties = validProperties(password);
    properties.remove("fuzegate.environment");
    assertStartupRefused(properties, "FG-CFG-ENVIRONMENT", password, output);
  }

  @Test
  void refusesDevelopmentFixturesInProduction(CapturedOutput output) {
    String password = TestSecrets.randomSecret();
    Map<String, String> properties = validProperties(password);
    properties.put("fuzegate.environment", "PRODUCTION");
    properties.put("fuzegate.dev.synthetic-fixtures-enabled", "true");
    assertStartupRefused(properties, "FG-CFG-DEV-FEATURE", password, output);
  }

  @Test
  void refusesPlaceholderDatabasePassword(CapturedOutput output) {
    String placeholder = "__GENERATE_WITH_scripts_dev_py_secrets__";
    assertStartupRefused(validProperties(placeholder), "FG-CFG-DB-PASSWORD", placeholder, output);
  }

  @Test
  void refusesPrivilegedDatabaseRole(CapturedOutput output) {
    String password = TestSecrets.randomSecret();
    Map<String, String> properties = validProperties(password);
    properties.put("spring.datasource.username", "fuzegate_migrator");
    assertStartupRefused(properties, "FG-CFG-DB-ROLE", password, output);
  }

  @Test
  void refusesNonPostgresDatabase(CapturedOutput output) {
    String password = TestSecrets.randomSecret();
    Map<String, String> properties = validProperties(password);
    properties.put("spring.datasource.url", "jdbc:h2:mem:fuzegate");
    assertStartupRefused(properties, "FG-CFG-DB-URL", password, output);
  }

  @Test
  void refusesSensitiveDispatchWhileSecurityDependenciesAreMissing(CapturedOutput output) {
    String password = TestSecrets.randomSecret();
    Map<String, String> properties = validProperties(password);
    properties.put("fuzegate.dispatch.sensitive-enabled", "true");
    assertStartupRefused(properties, "FG-CFG-DISPATCH", password, output);
  }

  private void assertStartupRefused(
      Map<String, String> properties, String ruleId, String secret, CapturedOutput output) {
    assertThatThrownBy(() -> ServiceUnderTest.start(applicationClass(), properties).close())
        .hasStackTraceContaining(ruleId)
        .satisfies(failure -> assertThat(stackTraceOf(failure)).doesNotContain(secret));
    assertThat(output.getAll()).doesNotContain(secret);
  }

  private static String stackTraceOf(Throwable failure) {
    StringWriter writer = new StringWriter();
    failure.printStackTrace(new PrintWriter(writer));
    return writer.toString();
  }
}
