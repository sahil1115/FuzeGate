package dev.fuzegate.control.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.control.human.OidcSettings;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C1: a simulated-MFA development IdP and plain-http identity endpoints can never be
 * configured outside DEV and CI (AT-APPR-07, AT-FC-03). Every deployment environment is paired with
 * every relevant profile; only DEV and CI accept the development IdP, and only the development IdP
 * may use a loopback http issuer. The service-level refusal at startup is covered by {@code
 * ControlConfigurationTest}; the executor's development credential file and the development tools
 * are refused outside DEV/CI by {@code CredentialProvidersTest} and {@code DevEnvironmentGateTest}.
 */
@Tag("AT-APPR-07")
@Tag("AT-FC-03")
class DevelopmentIdentityProductionTableTest {

  private static ControlProperties properties(String issuer, Boolean development) {
    return new ControlProperties(
        issuer,
        "fuzegate-control",
        null,
        List.of("mfa"),
        null,
        Duration.ofMinutes(10),
        development,
        "unused-key-file",
        null,
        null,
        null,
        null,
        Duration.ofMinutes(30),
        null,
        null,
        null,
        null);
  }

  @Test
  void theDevelopmentIdpIsRefusedOutsideDevAndCi() {
    for (DeploymentEnvironment environment : DeploymentEnvironment.values()) {
      for (String issuer : List.of("http://127.0.0.1:8099", "https://idp.example.test")) {
        ControlProperties dev = properties(issuer, true);
        if (environment.allowsDevelopmentOnlyFeatures()) {
          OidcSettings settings = ControlApiConfiguration.oidcSettings(dev, environment);
          assertThat(settings.development()).as("%s %s", environment, issuer).isTrue();
        } else {
          assertThatThrownBy(() -> ControlApiConfiguration.oidcSettings(dev, environment))
              .as("%s %s", environment, issuer)
              .hasMessageContaining("FG-CFG-HUMAN-IDP-DEV");
        }
      }
    }
    assertThat(
            List.of(DeploymentEnvironment.values()).stream()
                .filter(DeploymentEnvironment::allowsDevelopmentOnlyFeatures)
                .toList())
        .containsExactlyInAnyOrder(DeploymentEnvironment.DEV, DeploymentEnvironment.CI);
  }

  @Test
  void aNonDevelopmentProfileNeedsHttpsInEveryEnvironment() {
    for (DeploymentEnvironment environment : DeploymentEnvironment.values()) {
      for (Boolean development : new Boolean[] {null, false}) {
        for (String issuer :
            List.of(
                "http://127.0.0.1:8099",
                "http://localhost:8099",
                "http://idp.example.test",
                "ftp://idp.example.test")) {
          ControlProperties p = properties(issuer, development);
          assertThatThrownBy(() -> ControlApiConfiguration.oidcSettings(p, environment))
              .as("%s %s %s", environment, development, issuer)
              .hasMessageContaining("FG-CFG-HUMAN-IDP-TLS");
        }
        OidcSettings https =
            ControlApiConfiguration.oidcSettings(
                properties("https://idp.example.test", development), environment);
        assertThat(https.development()).isFalse();
      }
    }
  }

  @Test
  void aDevelopmentIdpNeverUsesARemotePlainHttpIssuer() {
    for (DeploymentEnvironment environment :
        List.of(DeploymentEnvironment.DEV, DeploymentEnvironment.CI)) {
      assertThatThrownBy(
              () ->
                  ControlApiConfiguration.oidcSettings(
                      properties("http://idp.example.test", true), environment))
          .hasMessageContaining("FG-CFG-HUMAN-IDP-TLS");
    }
  }

  @Test
  void aProfileWithoutMfaClaimsOrFreshnessIsRefusedEverywhere() {
    for (DeploymentEnvironment environment : DeploymentEnvironment.values()) {
      ControlProperties noMfa =
          new ControlProperties(
              "https://idp.example.test",
              "fuzegate-control",
              null,
              null,
              null,
              Duration.ofMinutes(10),
              false,
              "unused-key-file",
              null,
              null,
              null,
              null,
              Duration.ofMinutes(30),
              null,
              null,
              null,
              null);
      assertThatThrownBy(() -> ControlApiConfiguration.oidcSettings(noMfa, environment))
          .hasMessageContaining("FG-CFG-HUMAN-MFA");
      ControlProperties stale =
          new ControlProperties(
              "https://idp.example.test",
              "fuzegate-control",
              null,
              List.of("mfa"),
              null,
              Duration.ofHours(2),
              false,
              "unused-key-file",
              null,
              null,
              null,
              null,
              Duration.ofMinutes(30),
              null,
              null,
              null,
              null);
      assertThatThrownBy(() -> ControlApiConfiguration.oidcSettings(stale, environment))
          .hasMessageContaining("FG-CFG-HUMAN-FRESHNESS");
    }
  }
}
