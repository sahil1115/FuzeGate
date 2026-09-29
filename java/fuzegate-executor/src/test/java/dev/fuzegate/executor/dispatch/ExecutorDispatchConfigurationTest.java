package dev.fuzegate.executor.dispatch;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.executor.credential.CredentialProvider;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantSigning;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * Phase 8 startup rules for the dispatch path (AT-FC-03): all-or-nothing configuration, a grant
 * trust file without private key material, the executor's service identity, and a payments
 * destination that is a plain address, with plain http only for a registered private service in
 * DEV/CI. Without configuration the route refuses everything; even when configured it refuses while
 * the platform dispatch guard is closed.
 */
@Tag("AT-FC-03")
@Tag("AT-MED-01")
class ExecutorDispatchConfigurationTest {

  private static final DriverManagerDataSource NO_DATABASE =
      new DriverManagerDataSource("jdbc:postgresql://127.0.0.1:1/none");

  private static Path write(Path dir, String name, String content) throws IOException {
    return Files.writeString(dir.resolve(name), content, StandardCharsets.UTF_8);
  }

  private static ExecutorDispatchProperties props(
      String executor, String trust, String url, List<String> ranges) {
    return new ExecutorDispatchProperties(executor, trust, url, ranges, null, null);
  }

  @Test
  void rulesForTheDispatchPath(@TempDir Path dir) throws IOException {
    KeyPair keys = GrantSigning.generate();
    Path trust =
        write(dir, "grant-trust.json", GrantKeys.trustDocument(Map.of("k1", keys.getPublic())));
    Path signer =
        write(dir, "grant-signer.json", GrantKeys.signerDocument("k1", keys.getPrivate()));
    Path service =
        write(dir, "svc.jwks.json", SigningKeys.publicJwkSet(SigningKeys.generate("svc-1")));
    List<String> range = List.of("10.96.100.12/32");

    // Nothing configured: disabled, and every request is refused.
    DispatchGateway disabled =
        ExecutorDispatchConfiguration.from(
            props(null, null, null, null),
            null,
            null,
            DeploymentEnvironment.PRODUCTION,
            CredentialProvider.NONE,
            NO_DATABASE,
            () -> true);
    assertThat(disabled.configured()).isFalse();
    assertThat(disabled.handle("token", new byte[] {'{', '}'}))
        .isEqualTo(DispatchResult.Refused.of(DispatchRefusal.DISPATCH_DISABLED, "NOT_CONFIGURED"));

    // Complete: configured, but refused while the platform guard is closed.
    DispatchGateway configured =
        ExecutorDispatchConfiguration.from(
            props("executor-refunds-01", trust.toString(), "http://payments.test:8090", range),
            "https://broker.test",
            service.toString(),
            DeploymentEnvironment.DEV,
            CredentialProvider.NONE,
            NO_DATABASE,
            () -> false);
    assertThat(configured.configured()).isTrue();
    assertThat(configured.handle("token", new byte[] {'{', '}'}))
        .isEqualTo(DispatchResult.Refused.of(DispatchRefusal.DISPATCH_DISABLED));

    // Partial configuration, a missing service identity, a trust file with private key material,
    // an unsafe address or plain http outside DEV/CI refuse startup.
    List<Runnable> refused =
        List.of(
            () ->
                ExecutorDispatchConfiguration.from(
                    props("executor-refunds-01", null, null, range),
                    "https://broker.test",
                    service.toString(),
                    DeploymentEnvironment.DEV,
                    CredentialProvider.NONE,
                    NO_DATABASE,
                    () -> true),
            () ->
                ExecutorDispatchConfiguration.from(
                    props(
                        "executor-refunds-01",
                        trust.toString(),
                        "http://payments.test:8090",
                        range),
                    null,
                    null,
                    DeploymentEnvironment.DEV,
                    CredentialProvider.NONE,
                    NO_DATABASE,
                    () -> true),
            () ->
                ExecutorDispatchConfiguration.from(
                    props(
                        "executor-refunds-01",
                        signer.toString(),
                        "http://payments.test:8090",
                        range),
                    "https://broker.test",
                    service.toString(),
                    DeploymentEnvironment.DEV,
                    CredentialProvider.NONE,
                    NO_DATABASE,
                    () -> true),
            () ->
                ExecutorDispatchConfiguration.from(
                    props(
                        "executor-refunds-01", trust.toString(), "http://u:p@payments.test", range),
                    "https://broker.test",
                    service.toString(),
                    DeploymentEnvironment.DEV,
                    CredentialProvider.NONE,
                    NO_DATABASE,
                    () -> true),
            () ->
                ExecutorDispatchConfiguration.from(
                    props(
                        "executor-refunds-01",
                        trust.toString(),
                        "http://payments.test:8090",
                        range),
                    "https://broker.test",
                    service.toString(),
                    DeploymentEnvironment.PILOT,
                    CredentialProvider.NONE,
                    NO_DATABASE,
                    () -> true),
            () ->
                ExecutorDispatchConfiguration.from(
                    props(
                        "executor-refunds-01",
                        trust.toString(),
                        "http://payments.test:8090",
                        List.of()),
                    "https://broker.test",
                    service.toString(),
                    DeploymentEnvironment.DEV,
                    CredentialProvider.NONE,
                    NO_DATABASE,
                    () -> true));
    for (int i = 0; i < refused.size(); i++) {
      Runnable startup = refused.get(i);
      assertThatThrownBy(startup::run)
          .as("case " + i)
          .isInstanceOf(IllegalStateException.class)
          .hasMessageMatching("FG-CFG-EXECUTOR-(DISPATCH|TRANSPORT).*");
    }
  }
}
