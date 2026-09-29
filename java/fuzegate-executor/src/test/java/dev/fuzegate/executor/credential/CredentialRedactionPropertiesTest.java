package dev.fuzegate.executor.credential;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.DestinationCredential;
import dev.fuzegate.adapters.transport.RequestPath;
import dev.fuzegate.adapters.transport.TransportResult;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.executor.credential.SecretStore.SecretLease;
import dev.fuzegate.executor.credential.SecretStore.SecretReference;
import dev.fuzegate.executor.credential.SecretStore.SecretStoreException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint C1: credential redaction through nested errors (INV-02, AT-CRED-02, FS-05), with
 * synthetic credentials only. A secret store or credential source that fails with the secret in its
 * message, its cause chain or its suppressed exceptions never lets that text reach the exception
 * the executor raises, its string form, its stack trace, or the transport result; the credential
 * types never print it. Every check searches for the whole value and for every 16-character window
 * of it.
 */
@Tag("INV-02")
@Tag("AT-CRED-02")
@Tag("FS-05")
class CredentialRedactionPropertiesTest {

  private static final DestinationId PAYMENTS = new DestinationId("dest-synthetic-payments");
  private static final Clock CLOCK =
      Clock.fixed(Instant.parse("2026-09-26T10:00:00Z"), ZoneOffset.UTC);

  /** Everything a throwable renders: messages, causes, suppressed exceptions and stack frames. */
  private static String rendered(Throwable t) {
    StringWriter out = new StringWriter();
    t.printStackTrace(new PrintWriter(out));
    return out + "\n" + t;
  }

  private static void assertNoSecret(String text, String secret) {
    assertThat(text).doesNotContain(secret);
    for (int i = 0; i + 16 <= secret.length(); i++) {
      assertThat(text).as("window at %d", i).doesNotContain(secret.substring(i, i + 16));
    }
  }

  /** A failure carrying the secret everywhere a throwable can carry text. */
  private static RuntimeException leaky(String secret) {
    IllegalStateException root = new IllegalStateException("root cause: " + secret);
    RuntimeException middle = new RuntimeException("middle: token=" + secret, root);
    RuntimeException top = new RuntimeException("store said " + secret, middle);
    top.addSuppressed(new IllegalArgumentException("suppressed " + secret));
    return top;
  }

  /** How a hostile or broken secret store misbehaves. */
  enum Failure {
    RUNTIME_WITH_SECRET,
    STORE_EXCEPTION_WITH_SECRET,
    EXPIRED_LEASE,
    WRONG_MODEL,
    NULL_LEASE
  }

  @Property(tries = 1_000, seed = "20260926701")
  void aFailingStoreNeverLeaksTheSecret(@ForAll("secrets") String secret, @ForAll Failure failure) {
    AtomicInteger calls = new AtomicInteger();
    SecretStore store =
        reference -> {
          calls.incrementAndGet();
          return switch (failure) {
            case RUNTIME_WITH_SECRET -> throw leaky(secret);
            case STORE_EXCEPTION_WITH_SECRET -> throw new SecretStoreException(secret);
            case EXPIRED_LEASE ->
                new SecretLease(secret, "v1", CLOCK.instant(), CredentialModel.PER_CALL_TOKEN);
            case WRONG_MODEL ->
                new SecretLease(
                    secret, "v1", CLOCK.instant().plusSeconds(600), CredentialModel.STATIC_API_KEY);
            case NULL_LEASE -> null;
          };
        };
    LeasedCredentialProvider provider =
        new LeasedCredentialProvider(
            Map.of(PAYMENTS, new SecretReference("fuzegate/payments/sandbox")),
            store,
            CLOCK,
            Duration.ofMinutes(2),
            CredentialModel.PER_CALL_TOKEN);
    Throwable thrown = null;
    try {
      provider.credential(PAYMENTS);
    } catch (RuntimeException e) {
      thrown = e;
    }
    assertThat(thrown).as("the executor denies").isNotNull();
    assertThat(calls.get()).isEqualTo(1);
    assertNoSecret(rendered(thrown), secret);
    assertNoSecret(provider.toString(), secret);
    // The transport view refuses without sending, and says only a code.
    Throwable viaTransport = null;
    try {
      Credentials.forTransport(provider, PAYMENTS).bearerToken();
    } catch (RuntimeException e) {
      viaTransport = e;
    }
    assertThat(viaTransport).isNotNull();
    assertNoSecret(rendered(viaTransport), secret);
  }

  /** The credential types never print their value, whatever it is. */
  @Property(tries = 1_000, seed = "20260926702")
  void credentialTypesNeverPrintTheValue(@ForAll("secrets") String secret) {
    SecretLease lease =
        new SecretLease(
            secret, "v1", CLOCK.instant().plusSeconds(600), CredentialModel.PER_CALL_TOKEN);
    LeasedCredentialProvider provider =
        new LeasedCredentialProvider(
            Map.of(PAYMENTS, new SecretReference("fuzegate/payments/sandbox")),
            reference -> lease,
            CLOCK,
            Duration.ofMinutes(2),
            CredentialModel.PER_CALL_TOKEN);
    ProviderCredential credential = provider.credential(PAYMENTS);
    assertThat(credential.value()).isEqualTo(secret);
    DestinationCredential transport = Credentials.forTransport(provider, PAYMENTS);
    for (Object o : List.of(lease, provider, credential, transport)) {
      assertNoSecret(o.toString(), secret);
    }
  }

  /**
   * A credential source that fails with the secret in a nested exception makes the constrained
   * transport refuse before any connection (no host resolution), with a code-only result.
   */
  @Property(tries = 300, seed = "20260926703")
  void theTransportRefusesWithACodeWhenTheCredentialFails(@ForAll("secrets") String secret) {
    AtomicInteger resolutions = new AtomicInteger();
    DestinationCredential failing =
        () -> {
          throw leaky(secret);
        };
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            ApprovedDestination.fromBaseUrl(
                PAYMENTS, "http://127.0.0.1:9", List.of(Cidr.parse("127.0.0.1/32")), List.of()),
            failing,
            host -> {
              resolutions.incrementAndGet();
              return List.of(InetAddress.getLoopbackAddress());
            },
            Duration.ofMillis(200),
            Duration.ofMillis(200))) {
      TransportResult result =
          transport.get(RequestPath.of("provider", "v1", "health").build(), 1_024);
      assertThat(result).isEqualTo(new TransportResult.NotSent("CREDENTIAL_UNAVAILABLE", false));
      assertNoSecret(result.toString(), secret);
      assertThat(resolutions.get()).isZero();
    }
  }

  /** Synthetic credentials of the accepted form (printable ASCII, 32 to 512 characters). */
  @Provide
  Arbitrary<String> secrets() {
    return Arbitraries.strings()
        .withCharRange('!', '~')
        .ofMinLength(32)
        .ofMaxLength(96)
        .map(s -> "fgtest-SYNTHETIC-" + s)
        .filter(s -> ProviderCredential.FORM.matcher(s).matches());
  }
}
