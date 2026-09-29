package dev.fuzegate.control;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantSigning;
import dev.fuzegate.testing.AbstractServiceConfigurationTest;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.ServiceUnderTest;
import dev.fuzegate.testing.TestSecrets;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Startup refusals of the control plane (AT-FC-03, AT-APPR-07): a development IdP (simulated MFA)
 * outside DEV/CI, a plain-http issuer, an IdP profile without MFA claims, partial configuration and
 * a short expansion review delay outside DEV/CI are all refused at startup.
 */
class ControlConfigurationTest extends AbstractServiceConfigurationTest {

  @TempDir Path dir;

  @Override
  protected Class<?> applicationClass() {
    return ControlApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.CONTROL;
  }

  private Map<String, String> properties(String environment) throws IOException {
    Path key = dir.resolve("grant-key.json");
    Files.writeString(
        key, GrantKeys.signerDocument("grant-k1", GrantSigning.generate().getPrivate()));
    Map<String, String> p =
        new LinkedHashMap<>(
            ServiceUnderTest.baseProperties(
                "jdbc:postgresql://127.0.0.1:1/fuzegate",
                DbRole.CONTROL.roleName(),
                TestSecrets.randomSecret()));
    p.put("fuzegate.environment", environment);
    p.put("fuzegate.control.human-issuer", "https://idp.example.test");
    p.put("fuzegate.control.human-audience", "fuzegate-control");
    p.put("fuzegate.control.human-mfa-amr", "mfa");
    p.put("fuzegate.control.human-max-auth-age", "PT10M");
    p.put("fuzegate.control.grant-signing-key-file", key.toString());
    p.put("fuzegate.control.expansion-delay", "PT30M");
    return p;
  }

  private void refused(Map<String, String> properties, String rule) {
    assertThatThrownBy(() -> ServiceUnderTest.start(applicationClass(), properties).close())
        .hasStackTraceContaining(rule);
  }

  @Test
  void aCompleteProductionProfileStarts() throws IOException {
    try (ServiceUnderTest service =
        ServiceUnderTest.start(applicationClass(), properties("PRODUCTION"))) {
      assertThat(service.get("/actuator/health/liveness").statusCode()).isEqualTo(200);
    }
  }

  @Test
  @Tag("AT-APPR-07")
  void aDevelopmentIdpWithSimulatedMfaIsRefusedOutsideDevAndCi() throws IOException {
    for (String environment : new String[] {"PILOT", "PRODUCTION"}) {
      Map<String, String> p = properties(environment);
      p.put("fuzegate.control.human-development-idp", "true");
      refused(p, "FG-CFG-HUMAN-IDP-DEV");
    }
  }

  @Test
  @Tag("AT-APPR-07")
  void anUnsafeIdpProfileIsRefused() throws IOException {
    Map<String, String> http = properties("PRODUCTION");
    http.put("fuzegate.control.human-issuer", "http://idp.example.test");
    refused(http, "FG-CFG-HUMAN-IDP-TLS");
    Map<String, String> noMfa = properties("PRODUCTION");
    noMfa.remove("fuzegate.control.human-mfa-amr");
    refused(noMfa, "FG-CFG-HUMAN-MFA");
    Map<String, String> stale = properties("PRODUCTION");
    stale.put("fuzegate.control.human-max-auth-age", "PT8H");
    refused(stale, "FG-CFG-HUMAN-FRESHNESS");
    Map<String, String> hmac = properties("PRODUCTION");
    hmac.put("fuzegate.control.human-algorithms", "HS256");
    refused(hmac, "FG-CFG-HUMAN-IDP");
  }

  @Test
  void partialOrUnsafeControlConfigurationIsRefused() throws IOException {
    Map<String, String> partial = properties("CI");
    partial.remove("fuzegate.control.grant-signing-key-file");
    refused(partial, "FG-CFG-CONTROL");
    Map<String, String> shortDelay = properties("PILOT");
    shortDelay.put("fuzegate.control.expansion-delay", "PT1M");
    refused(shortDelay, "FG-CFG-CONTROL-DELAY");
    Map<String, String> workflow = properties("CI");
    workflow.put("fuzegate.control.workflow-issuer", "https://workflows.test");
    refused(workflow, "FG-CFG-CONTROL-WORKFLOW");
  }
}
