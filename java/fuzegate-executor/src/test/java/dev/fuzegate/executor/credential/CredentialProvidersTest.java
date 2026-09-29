package dev.fuzegate.executor.credential;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.adapters.transport.CredentialUnavailableException;
import dev.fuzegate.adapters.transport.DestinationCredential;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.executor.credential.SecretStore.SecretLease;
import dev.fuzegate.executor.credential.SecretStore.SecretReference;
import dev.fuzegate.executor.credential.SecretStore.SecretStoreException;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Phase 8 credential custody (INV-02, AT-CRED-02/03, FS-05): the executor's providers supply a
 * credential for a registered destination only, rotate without restart, never fall back to a stale
 * or static value when their source fails, never show a value in {@code toString}, exception
 * messages or refusal texts, and the development file source is refused outside DEV/CI while the
 * managed source is refused until a store client is reviewed (H-14).
 */
@Tag("INV-02")
@Tag("AT-CRED-02")
@Tag("AT-CRED-03")
@Tag("FS-05")
class CredentialProvidersTest {

  private static final String KEY_V1 = "fgtest-CREDMARKER-v1-0123456789abcdef0123456789";
  private static final String KEY_V2 = "fgtest-CREDMARKER-v2-fedcba9876543210fedcba9876";
  private static final DestinationId PAYMENTS = new DestinationId("dest-synthetic-payments");
  private static final DestinationId OTHER = new DestinationId("dest-attacker-payments");

  /** A clock the test moves. */
  private static final class TestClock extends Clock {
    private Instant now = Instant.parse("2026-09-26T10:00:00Z");

    void advance(Duration d) {
      now = now.plus(d);
    }

    @Override
    public ZoneOffset getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(java.time.ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  private static Path write(Path dir, String content) throws IOException {
    return Files.writeString(dir.resolve("provider.key"), content, StandardCharsets.US_ASCII);
  }

  @Test
  void theDevelopmentFileProviderRotatesAndNeverFallsBack(@TempDir Path dir) throws IOException {
    Path file = write(dir, KEY_V1 + "\n");
    TestClock clock = new TestClock();
    DevelopmentFileCredentialProvider provider =
        new DevelopmentFileCredentialProvider(file, Set.of(PAYMENTS), clock, Duration.ofSeconds(30))
            .verifiedAtStartup();
    ProviderCredential first = provider.credential(PAYMENTS);
    assertThat(first.value()).isEqualTo(KEY_V1);
    assertThat(first.model()).isEqualTo(CredentialModel.STATIC_API_KEY);
    String firstVersion = first.keyVersion();

    // Rotation: the file is replaced; after the refresh interval the new key is used.
    write(dir, KEY_V2);
    assertThat(provider.credential(PAYMENTS).value()).isEqualTo(KEY_V1);
    clock.advance(Duration.ofSeconds(31));
    ProviderCredential rotated = provider.credential(PAYMENTS);
    assertThat(rotated.value()).isEqualTo(KEY_V2);
    assertThat(rotated.keyVersion()).isNotEqualTo(firstVersion).doesNotContain("CREDMARKER");

    // The source breaks: no fallback to the last good value.
    write(dir, "short");
    clock.advance(Duration.ofSeconds(31));
    assertThatThrownBy(() -> provider.credential(PAYMENTS))
        .isInstanceOf(CredentialUnavailableException.class)
        .hasMessage("CREDENTIAL_MALFORMED");
    Files.delete(file);
    assertThatThrownBy(() -> provider.credential(PAYMENTS))
        .isInstanceOf(CredentialUnavailableException.class)
        .hasMessage("CREDENTIAL_SOURCE_UNREADABLE");
    assertThat(provider.available(PAYMENTS)).isFalse();

    // Unregistered destinations never get the key.
    write(dir, KEY_V1);
    assertThatThrownBy(() -> provider.credential(OTHER))
        .isInstanceOf(CredentialUnavailableException.class)
        .hasMessage("NO_CREDENTIAL_FOR_DESTINATION");
  }

  @Test
  void valuesNeverAppearInStringsOrMessages(@TempDir Path dir) throws IOException {
    Path file = write(dir, KEY_V1);
    CredentialProvider provider =
        CredentialProviders.fromConfiguration(
            null, file.toString(), Set.of(PAYMENTS), DeploymentEnvironment.DEV, Clock.systemUTC());
    ProviderCredential credential = provider.credential(PAYMENTS);
    DestinationCredential transport = Credentials.forTransport(provider, PAYMENTS);
    assertThat(transport.bearerToken()).isEqualTo(KEY_V1);
    for (Object o : new Object[] {provider, credential, transport}) {
      assertThat(o.toString()).doesNotContain("CREDMARKER").contains("redacted");
    }
    SecretLease lease =
        new SecretLease(
            KEY_V1, "v7", Instant.now().plusSeconds(60), CredentialModel.PER_CALL_TOKEN);
    assertThat(lease.toString()).doesNotContain("CREDMARKER");
    // Constructing from malformed material never echoes it.
    assertThatThrownBy(
            () ->
                new SecretLease(
                    "CREDMARKER with spaces is not a key",
                    "v1",
                    Instant.now(),
                    CredentialModel.PER_CALL_TOKEN))
        .hasMessageNotContaining("CREDMARKER");
    assertThatThrownBy(
            () ->
                new ProviderCredential(
                    PAYMENTS,
                    CredentialModel.STATIC_API_KEY,
                    "v",
                    java.util.Optional.empty(),
                    "CREDMARKER short"))
        .hasMessageNotContaining("CREDMARKER");
    // A credential for another destination is refused by the transport view.
    CredentialProvider wrong =
        new CredentialProvider() {
          @Override
          public ProviderCredential credential(DestinationId destination) {
            return new ProviderCredential(
                OTHER, CredentialModel.STATIC_API_KEY, "v1", java.util.Optional.empty(), KEY_V1);
          }

          @Override
          public CredentialModel model() {
            return CredentialModel.STATIC_API_KEY;
          }
        };
    assertThatThrownBy(() -> Credentials.forTransport(wrong, PAYMENTS).bearerToken())
        .hasMessage("CREDENTIAL_FOR_OTHER_DESTINATION");
  }

  @Test
  @Tag("AT-FC-03")
  void startupRulesRefuseUnsafeSources(@TempDir Path dir) throws IOException {
    Path file = write(dir, KEY_V1);
    for (DeploymentEnvironment env :
        new DeploymentEnvironment[] {
          DeploymentEnvironment.PILOT, DeploymentEnvironment.PRODUCTION
        }) {
      assertThatThrownBy(
              () ->
                  CredentialProviders.fromConfiguration(
                      null, file.toString(), Set.of(PAYMENTS), env, Clock.systemUTC()))
          .hasMessageContaining("FG-CFG-CREDENTIAL-DEV")
          .hasMessageNotContaining("CREDMARKER");
    }
    assertThatThrownBy(
            () ->
                CredentialProviders.fromConfiguration(
                    "managed",
                    null,
                    Set.of(PAYMENTS),
                    DeploymentEnvironment.PRODUCTION,
                    Clock.systemUTC()))
        .hasMessageContaining("FG-CFG-CREDENTIAL-SOURCE")
        .hasMessageContaining("H-14");
    assertThatThrownBy(
            () ->
                CredentialProviders.fromConfiguration(
                    "env-var",
                    file.toString(),
                    Set.of(PAYMENTS),
                    DeploymentEnvironment.DEV,
                    Clock.systemUTC()))
        .hasMessageContaining("FG-CFG-CREDENTIAL-SOURCE");
    assertThatThrownBy(
            () ->
                CredentialProviders.fromConfiguration(
                    "development-file",
                    null,
                    Set.of(PAYMENTS),
                    DeploymentEnvironment.DEV,
                    Clock.systemUTC()))
        .hasMessageContaining("FG-CFG-CREDENTIAL-DEV");
    Path bad = Files.writeString(dir.resolve("bad.key"), "CREDMARKER-too short");
    assertThatThrownBy(
            () ->
                CredentialProviders.fromConfiguration(
                    null,
                    bad.toString(),
                    Set.of(PAYMENTS),
                    DeploymentEnvironment.DEV,
                    Clock.systemUTC()))
        .hasMessageContaining("provider credential file")
        .hasMessageNotContaining("CREDMARKER");
    // Nothing configured: every call is refused; there is no default credential anywhere.
    CredentialProvider none =
        CredentialProviders.fromConfiguration(
            null, null, Set.of(PAYMENTS), DeploymentEnvironment.PRODUCTION, Clock.systemUTC());
    assertThat(none).isSameAs(CredentialProvider.NONE);
    assertThatThrownBy(() -> none.credential(PAYMENTS)).hasMessage("NO_CREDENTIAL_SOURCE");
  }

  @Test
  void leasedCredentialsRenewAndDenyWhenTheStoreFailsPastExpiry() {
    TestClock clock = new TestClock();
    AtomicInteger fetches = new AtomicInteger();
    boolean[] storeUp = {true};
    String[] value = {KEY_V1};
    SecretStore store =
        reference -> {
          fetches.incrementAndGet();
          if (!storeUp[0]) {
            throw new SecretStoreException("STORE_UNREACHABLE");
          }
          return new SecretLease(
              value[0],
              "lease-" + fetches.get(),
              clock.instant().plus(Duration.ofMinutes(10)),
              CredentialModel.PER_CALL_TOKEN);
        };
    LeasedCredentialProvider provider =
        new LeasedCredentialProvider(
            Map.of(PAYMENTS, new SecretReference("fuzegate/payments/sandbox")),
            store,
            clock,
            Duration.ofMinutes(2),
            CredentialModel.PER_CALL_TOKEN);
    assertThat(provider.credential(PAYMENTS).value()).isEqualTo(KEY_V1);
    assertThat(provider.credential(PAYMENTS).expiresAt()).isPresent();
    assertThat(fetches.get()).isEqualTo(1);

    // Inside the renewal window: renewed, and a rotated secret takes effect.
    value[0] = KEY_V2;
    clock.advance(Duration.ofMinutes(9));
    assertThat(provider.credential(PAYMENTS).value()).isEqualTo(KEY_V2);
    assertThat(fetches.get()).isEqualTo(2);

    // The store fails while the current lease is still valid: the valid lease is used, and only
    // until its own expiry.
    storeUp[0] = false;
    clock.advance(Duration.ofMinutes(9));
    assertThat(provider.credential(PAYMENTS).value()).isEqualTo(KEY_V2);
    clock.advance(Duration.ofMinutes(2));
    assertThatThrownBy(() -> provider.credential(PAYMENTS))
        .isInstanceOf(CredentialUnavailableException.class)
        .hasMessage("CREDENTIAL_STORE_UNAVAILABLE");
    assertThat(provider.available(PAYMENTS)).isFalse();

    // A lease that is already expired, or of another credential model, is refused.
    storeUp[0] = true;
    LeasedCredentialProvider expired =
        new LeasedCredentialProvider(
            Map.of(PAYMENTS, new SecretReference("fuzegate/payments/sandbox")),
            reference ->
                new SecretLease(
                    KEY_V1, "old", clock.instant().minusSeconds(1), CredentialModel.PER_CALL_TOKEN),
            clock,
            Duration.ZERO,
            CredentialModel.PER_CALL_TOKEN);
    assertThatThrownBy(() -> expired.credential(PAYMENTS))
        .hasMessage("CREDENTIAL_STORE_UNAVAILABLE");
    LeasedCredentialProvider staticInsteadOfLeased =
        new LeasedCredentialProvider(
            Map.of(PAYMENTS, new SecretReference("fuzegate/payments/sandbox")),
            reference ->
                new SecretLease(
                    KEY_V1, "k", clock.instant().plusSeconds(600), CredentialModel.STATIC_API_KEY),
            clock,
            Duration.ZERO,
            CredentialModel.PER_CALL_TOKEN);
    assertThatThrownBy(() -> staticInsteadOfLeased.credential(PAYMENTS))
        .hasMessage("CREDENTIAL_MODEL_MISMATCH");
    assertThatThrownBy(() -> provider.credential(OTHER))
        .hasMessage("NO_CREDENTIAL_FOR_DESTINATION");
    assertThat(provider.toString()).doesNotContain("CREDMARKER");
    assertThatThrownBy(() -> new SecretReference("../../etc/passwd"))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
