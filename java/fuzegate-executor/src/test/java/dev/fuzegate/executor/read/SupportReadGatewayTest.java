package dev.fuzegate.executor.read;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.JWKSet;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.executor.credential.CredentialProvider;
import dev.fuzegate.executor.credential.CredentialProviders;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Checkpoint A1 configuration tests (AT-FC-03, INV-02), extended in Phase 5 (AT-NET-02): the
 * executor's read path is all-or-nothing, refuses unsafe trust roots and malformed credentials,
 * never logs the credential, and accepts only a plain approved destination: plain http needs a
 * registered private range and is refused outside DEV/CI; public and metadata ranges cannot be
 * registered. Phase 8: the credential comes from the executor's credential provider, and the
 * development file provider is refused outside DEV/CI.
 */
@Tag("AT-FC-03")
@Tag("INV-02")
@Tag("AT-NET-02")
class SupportReadGatewayTest {

  private static final String KEY = "synthetic-provider-key-0123456789abcdef";
  private static final List<String> RANGE = List.of("10.96.100.12/32");

  private static Path write(Path dir, String name, String content) throws IOException {
    return Files.writeString(dir.resolve(name), content, StandardCharsets.UTF_8);
  }

  private static ExecutorReadProperties props(
      String issuer, String trust, String url, String credential, List<String> ranges) {
    return new ExecutorReadProperties(issuer, trust, url, credential, ranges, null);
  }

  private static final Set<DestinationId> DESTINATIONS =
      Set.of(SupportReadGateway.SUPPORT_DESTINATION);

  private static CredentialProvider credentials(
      ExecutorReadProperties properties, DeploymentEnvironment environment) {
    return CredentialProviders.fromConfiguration(
        null, properties.providerCredentialFile(), DESTINATIONS, environment, Clock.systemUTC());
  }

  private static SupportReadGateway dev(ExecutorReadProperties properties) {
    return SupportReadGateway.from(
        properties, DeploymentEnvironment.DEV, credentials(properties, DeploymentEnvironment.DEV));
  }

  @Test
  void noConfigurationDisablesTheReadPath() {
    assertThat(dev(props(null, null, null, null, null)).enabled()).isEmpty();
  }

  @Test
  void aCompleteSafeConfigurationEnablesIt(@TempDir Path dir) throws IOException {
    Path trust =
        write(dir, "svc.jwks.json", SigningKeys.publicJwkSet(SigningKeys.generate("svc-1")));
    Path credential = write(dir, "provider.key", KEY);
    SupportReadGateway gateway =
        dev(
            props(
                "https://svc",
                trust.toString(),
                "http://provider:8090",
                credential.toString(),
                RANGE));
    assertThat(gateway.enabled()).isPresent();
    // An https provider destination is accepted in PILOT, with or without registered private
    // ranges; the development file credential is not (Phase 8, ADR-0013).
    ExecutorReadProperties pilot =
        props(
            "https://svc",
            trust.toString(),
            "https://payments.example.test",
            credential.toString(),
            List.of());
    assertThat(SupportReadGateway.destination(pilot, DeploymentEnvironment.PILOT).host())
        .isEqualTo("payments.example.test");
    assertThat(
            SupportReadGateway.from(pilot, DeploymentEnvironment.PILOT, CredentialProvider.NONE)
                .enabled())
        .isPresent();
    assertThatThrownBy(() -> credentials(pilot, DeploymentEnvironment.PILOT))
        .hasMessageContaining("FG-CFG-CREDENTIAL-DEV")
        .hasMessageNotContaining(KEY);
  }

  @Test
  void partialConfigurationRefusesStartup(@TempDir Path dir) throws IOException {
    Path credential = write(dir, "provider.key", KEY);
    for (ExecutorReadProperties partial :
        new ExecutorReadProperties[] {
          props("https://svc", null, null, null, null),
          props(null, null, "http://provider:8090", credential.toString(), RANGE),
          props("https://svc", "x", "http://provider:8090", null, RANGE),
          props(null, null, null, null, RANGE)
        }) {
      assertThatThrownBy(() -> dev(partial)).hasMessageContaining("FG-CFG-EXECUTOR-READ");
    }
  }

  @Test
  void unsafeTrustRootsEndpointsAndCredentialsRefuseStartup(@TempDir Path dir) throws IOException {
    Path leaked =
        write(dir, "leaked.jwks.json", new JWKSet(SigningKeys.generate("svc-1")).toString(false));
    Path trust =
        write(dir, "svc.jwks.json", SigningKeys.publicJwkSet(SigningKeys.generate("svc-1")));
    Path good = write(dir, "provider.key", KEY);
    Path shortKey = write(dir, "short.key", "too-short");
    Path spaced = write(dir, "spaced.key", "has a space inside the synthetic key value!!");

    assertThatThrownBy(
            () ->
                dev(
                    props(
                        "https://svc",
                        leaked.toString(),
                        "http://provider:8090",
                        good.toString(),
                        RANGE)))
        .hasMessageContaining("private key material");
    for (Path bad : new Path[] {shortKey, spaced}) {
      assertThatThrownBy(
              () ->
                  dev(
                      props(
                          "https://svc",
                          trust.toString(),
                          "http://provider:8090",
                          bad.toString(),
                          RANGE)))
          .hasMessageContaining("provider credential file")
          .hasMessageNotContaining("too-short");
    }
    for (String endpoint :
        new String[] {
          "file:///etc/passwd",
          "http://u:p@provider:8090",
          "http://provider/?x=1",
          "http://provider:8090/prefix"
        }) {
      assertThatThrownBy(
              () -> dev(props("https://svc", trust.toString(), endpoint, good.toString(), RANGE)))
          .as(endpoint)
          .hasMessageContaining("FG-CFG-EXECUTOR-TRANSPORT");
    }
    CredentialProvider provider =
        CredentialProviders.fromConfiguration(
            null, good.toString(), DESTINATIONS, DeploymentEnvironment.DEV, Clock.systemUTC());
    assertThat(provider.toString()).doesNotContain(KEY);
    assertThat(provider.credential(SupportReadGateway.SUPPORT_DESTINATION).toString())
        .doesNotContain(KEY);
  }

  @Test
  void plaintextAndPrivateRangesAreConstrained(@TempDir Path dir) throws IOException {
    Path trust =
        write(dir, "svc.jwks.json", SigningKeys.publicJwkSet(SigningKeys.generate("svc-1")));
    Path good = write(dir, "provider.key", KEY);
    // Plain http without a registered private range: refused.
    assertThatThrownBy(
            () ->
                dev(
                    props(
                        "https://svc",
                        trust.toString(),
                        "http://provider:8090",
                        good.toString(),
                        List.of())))
        .hasMessageContaining("FG-CFG-EXECUTOR-TRANSPORT");
    // Plain http outside DEV/CI: refused even for a registered private service.
    assertThatThrownBy(
            () ->
                SupportReadGateway.from(
                    props(
                        "https://svc",
                        trust.toString(),
                        "http://provider:8090",
                        good.toString(),
                        RANGE),
                    DeploymentEnvironment.PILOT,
                    CredentialProvider.NONE))
        .hasMessageContaining("only in DEV/CI");
    // Metadata, public and overly wide ranges cannot be registered as private services.
    for (String range : new String[] {"169.254.169.254/32", "8.8.8.8/32", "10.0.0.0/7"}) {
      assertThatThrownBy(
              () ->
                  dev(
                      props(
                          "https://svc",
                          trust.toString(),
                          "http://provider:8090",
                          good.toString(),
                          List.of(range))))
          .as(range)
          .hasMessageContaining("FG-CFG-EXECUTOR-TRANSPORT");
    }
  }
}
