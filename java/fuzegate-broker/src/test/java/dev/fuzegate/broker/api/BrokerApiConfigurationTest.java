package dev.fuzegate.broker.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import dev.fuzegate.broker.action.BrokerActionProperties;
import dev.fuzegate.broker.identity.BrokerIdentityProperties;
import dev.fuzegate.broker.policy.BrokerPolicyProperties;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import dev.fuzegate.platform.config.FuzegateProperties;
import dev.fuzegate.platform.dispatch.DependencyState;
import dev.fuzegate.platform.dispatch.SecurityDependencyProbe;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Checkpoint A1 and Phase 4 configuration tests (AT-FC-03, INV-03, FS-01): the broker's identity
 * configuration is all-or-nothing, and with identity enabled a policy configuration is mandatory.
 * Nothing configured means every agent request is refused and WORKLOAD_IDENTITY is not READY; a
 * partial or unsafe configuration refuses startup. There is never an unauthenticated fallback.
 */
@Tag("AT-FC-03")
@Tag("INV-03")
class BrokerApiConfigurationTest {

  private final BrokerApiConfiguration configuration = new BrokerApiConfiguration();

  private static final BrokerActionProperties NO_ACTIONS =
      new BrokerActionProperties(null, null, null, null);

  private static final BrokerPolicyProperties DEV_POLICY =
      new BrokerPolicyProperties(
          "/policy/trust.json",
          "/policy/bundles",
          Duration.ZERO,
          Duration.ofSeconds(30),
          2,
          Duration.ofMillis(500),
          null,
          null,
          50,
          100);

  private static final FuzegateProperties CI =
      new FuzegateProperties(
          DeploymentEnvironment.CI,
          new FuzegateProperties.Dispatch(false),
          new FuzegateProperties.Dev(false));

  @Test
  void withoutIdentityConfigurationTheApiIsDisabledAndIdentityIsNotReady() {
    BrokerApi api =
        configuration.brokerApi(
            new BrokerIdentityProperties(null, null, null, null, null),
            DEV_POLICY,
            NO_ACTIONS,
            CI,
            null,
            null,
            Clock.systemUTC());
    assertThat(api.isEnabled()).isFalse();
    SecurityDependencyProbe probe = configuration.workloadIdentityProbe(api);
    assertThat(probe.currentState()).isEqualTo(DependencyState.UNAVAILABLE);
    assertThat(configuration.policyEvaluatorProbe(api).currentState())
        .isEqualTo(DependencyState.UNAVAILABLE);
  }

  @Test
  @Tag("FS-01")
  void policyConfigurationIsMandatoryAndUnsafeSettingsRefuseStartup() {
    BrokerPolicyProperties missing =
        new BrokerPolicyProperties(
            null,
            "/bundles",
            Duration.ZERO,
            Duration.ofSeconds(30),
            2,
            Duration.ofMillis(500),
            null,
            null,
            50,
            100);
    assertThatThrownBy(() -> BrokerApiConfiguration.checkPolicy(missing, DeploymentEnvironment.DEV))
        .hasMessageContaining("FG-CFG-POLICY");
    // Outside DEV/CI: the native library must be pinned and digest-checked.
    assertThatThrownBy(
            () ->
                BrokerApiConfiguration.checkPolicy(
                    policy(Duration.ofHours(1), null, null), DeploymentEnvironment.PILOT))
        .hasMessageContaining("FG-CFG-POLICY-NATIVE");
    // Outside DEV/CI: privilege expansion waits at least 15 minutes.
    assertThatThrownBy(
            () ->
                BrokerApiConfiguration.checkPolicy(
                    policy(Duration.ofMinutes(5), "/opt/lib.so", "a".repeat(64)),
                    DeploymentEnvironment.PRODUCTION))
        .hasMessageContaining("FG-CFG-POLICY-DELAY");
    // A library without a well-formed digest is refused everywhere.
    assertThatThrownBy(
            () ->
                BrokerApiConfiguration.checkPolicy(
                    policy(Duration.ZERO, "/opt/lib.so", "not-a-digest"),
                    DeploymentEnvironment.DEV))
        .hasMessageContaining("FG-CFG-POLICY-NATIVE");
    assertThatThrownBy(
            () ->
                BrokerApiConfiguration.checkPolicy(
                    policy(Duration.ofSeconds(-1), null, null), DeploymentEnvironment.DEV))
        .hasMessageContaining("FG-CFG-POLICY-DELAY");
    BrokerApiConfiguration.checkPolicy(
        policy(Duration.ofMinutes(15), "/opt/lib.so", "a".repeat(64)), DeploymentEnvironment.PILOT);
    BrokerApiConfiguration.checkPolicy(DEV_POLICY, DeploymentEnvironment.CI);
  }

  private static BrokerPolicyProperties policy(Duration delay, String library, String sha256) {
    return new BrokerPolicyProperties(
        "/trust.json",
        "/bundles",
        delay,
        Duration.ofSeconds(30),
        2,
        Duration.ofMillis(500),
        library,
        sha256,
        50,
        100);
  }

  @Test
  void aPartialConfigurationRefusesStartup(@TempDir Path dir) throws IOException {
    Path trust = trustRoot(dir);
    for (BrokerIdentityProperties partial :
        new BrokerIdentityProperties[] {
          new BrokerIdentityProperties("https://iss", null, null, null, null),
          new BrokerIdentityProperties("https://iss", trust.toString(), null, null, null),
          new BrokerIdentityProperties(
              "https://iss", trust.toString(), "https://svc", null, "http://executor:8081"),
          new BrokerIdentityProperties(null, null, null, null, "http://executor:8081")
        }) {
      assertThatThrownBy(
              () ->
                  configuration.brokerApi(
                      partial, DEV_POLICY, NO_ACTIONS, CI, null, null, Clock.systemUTC()))
          .hasMessageContaining("FG-CFG-BROKER-IDENTITY");
    }
  }

  /** Phase 10: the refund transaction's configuration is all or nothing, and needs identity. */
  @Test
  void refundTransactionConfigurationWithoutIdentityOrPartialRefusesStartup(@TempDir Path dir)
      throws IOException {
    assertThatThrownBy(
            () ->
                configuration.brokerApi(
                    new BrokerIdentityProperties(null, null, null, null, null),
                    DEV_POLICY,
                    new BrokerActionProperties("executor-refunds-01", null, null, null),
                    CI,
                    null,
                    null,
                    Clock.systemUTC()))
        .hasMessageContaining("FG-CFG-BROKER-ACTIONS");
    assertThatThrownBy(
            () ->
                BrokerApiConfiguration.actions(
                    new BrokerActionProperties(
                        "executor-refunds-01", null, "http://control:8080", null),
                    new BrokerIdentityProperties(null, null, null, null, null),
                    null,
                    null,
                    null,
                    () -> true,
                    Clock.systemUTC()))
        .hasMessageContaining("FG-CFG-BROKER-ACTIONS");
    assertThat(
            BrokerApiConfiguration.actions(
                NO_ACTIONS,
                new BrokerIdentityProperties(null, null, null, null, null),
                null,
                null,
                null,
                () -> true,
                Clock.systemUTC()))
        .isEmpty();
  }

  @Test
  void aTrustRootContainingPrivateKeyMaterialRefusesStartup(@TempDir Path dir) throws IOException {
    ECKey key = SigningKeys.generate("wl-key-1");
    Path leaked = dir.resolve("leaked.jwks.json");
    Files.writeString(leaked, new JWKSet(key).toString(false), StandardCharsets.UTF_8);
    Path signing = dir.resolve("svc.jwk");
    Files.writeString(
        signing, SigningKeys.privateJwk(SigningKeys.generate("svc-1")), StandardCharsets.UTF_8);
    BrokerIdentityProperties properties =
        new BrokerIdentityProperties(
            "https://iss", leaked.toString(), "https://svc", signing.toString(), "http://e:8081");
    assertThatThrownBy(
            () ->
                configuration.brokerApi(
                    properties, DEV_POLICY, NO_ACTIONS, CI, null, null, Clock.systemUTC()))
        .hasMessageContaining("private key material");
  }

  @Test
  void aServiceSigningKeyFileWithOnlyAPublicKeyRefusesStartup(@TempDir Path dir)
      throws IOException {
    Path trust = trustRoot(dir);
    Path publicOnly = dir.resolve("svc-public.jwk");
    Files.writeString(
        publicOnly,
        SigningKeys.generate("svc-1").toPublicJWK().toJSONString(),
        StandardCharsets.UTF_8);
    BrokerIdentityProperties properties =
        new BrokerIdentityProperties(
            "https://iss", trust.toString(), "https://svc", publicOnly.toString(), "http://e:8081");
    assertThatThrownBy(
            () ->
                configuration.brokerApi(
                    properties, DEV_POLICY, NO_ACTIONS, CI, null, null, Clock.systemUTC()))
        .hasMessageContaining("private");
  }

  private static Path trustRoot(Path dir) throws IOException {
    Path file = dir.resolve("workload.jwks.json");
    Files.writeString(
        file, SigningKeys.publicJwkSet(SigningKeys.generate("wl-key-1")), StandardCharsets.UTF_8);
    return file;
  }
}
