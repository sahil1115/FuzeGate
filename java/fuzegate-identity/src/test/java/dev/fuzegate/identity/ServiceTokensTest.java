package dev.fuzegate.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint A1: broker-to-executor service tokens are bound to the exact request body, to the
 * broker subject and to single use; a workload token is never a service token.
 */
@Tag("AT-ID-01")
@Tag("INV-02")
class ServiceTokensTest {

  private static final Instant NOW = Instant.parse("2026-09-23T10:00:00Z");
  private static final byte[] BODY =
      "{\"resource_id\":\"ticket-A-7\"}".getBytes(StandardCharsets.UTF_8);

  private final TestIssuers.Pair service = TestIssuers.executorService("svc-key-1");
  private final TokenVerifier verifier =
      new TokenVerifier(service.profile(), service.trustRoot(), ServiceTokens.CLAIMS);

  private static void rejected(Runnable call, Rejection expected) {
    assertThatThrownBy(call::run)
        .isInstanceOfSatisfying(
            IdentityRejectedException.class, e -> assertThat(e.rejection()).isEqualTo(expected));
  }

  @Test
  void aFreshTokenForTheSameBodyIsAcceptedOnce() {
    ReplayGuard guard = new ReplayGuard(100, TokenProfile.DEFAULT_CLOCK_SKEW);
    String token = ServiceTokens.issue(service.issuer(), BODY, NOW);
    assertThat(ServiceTokens.verify(verifier, guard, token, BODY, NOW).subject())
        .isEqualTo(ServiceTokens.BROKER_SUBJECT);
    rejected(() -> ServiceTokens.verify(verifier, guard, token, BODY, NOW), Rejection.REVOKED);
  }

  @Test
  void aTokenIsUselessForAnyOtherBody() {
    ReplayGuard guard = new ReplayGuard(100, TokenProfile.DEFAULT_CLOCK_SKEW);
    String token = ServiceTokens.issue(service.issuer(), BODY, NOW);
    byte[] other = "{\"resource_id\":\"ticket-B-3\"}".getBytes(StandardCharsets.UTF_8);
    rejected(
        () -> ServiceTokens.verify(verifier, guard, token, other, NOW), Rejection.BINDING_MISMATCH);
    // The failed attempt did not consume the token for its genuine body.
    assertThat(ServiceTokens.verify(verifier, guard, token, BODY, NOW).subject())
        .isEqualTo(ServiceTokens.BROKER_SUBJECT);
  }

  @Test
  void onlyTheBrokerSubjectAndABodyBindingAreAccepted() {
    ReplayGuard guard = new ReplayGuard(100, TokenProfile.DEFAULT_CLOCK_SKEW);
    String otherSubject =
        service
            .issuer()
            .issue(
                service.profile(),
                "fuzegate-control",
                Duration.ofSeconds(30),
                Map.of(ServiceTokens.CLAIM_BODY, ServiceTokens.bodyDigest(BODY)),
                NOW);
    rejected(
        () -> ServiceTokens.verify(verifier, guard, otherSubject, BODY, NOW),
        Rejection.UNKNOWN_SUBJECT);
    String unbound =
        service
            .issuer()
            .issue(
                service.profile(),
                ServiceTokens.BROKER_SUBJECT,
                Duration.ofSeconds(30),
                Map.of(),
                NOW);
    rejected(
        () -> ServiceTokens.verify(verifier, guard, unbound, BODY, NOW), Rejection.MISSING_CLAIM);
  }

  @Test
  void expiredServiceTokensAreRefused() {
    ReplayGuard guard = new ReplayGuard(100, TokenProfile.DEFAULT_CLOCK_SKEW);
    String token = ServiceTokens.issue(service.issuer(), BODY, NOW);
    Instant later = NOW.plus(ServiceTokens.TTL).plus(TokenProfile.DEFAULT_CLOCK_SKEW);
    rejected(() -> ServiceTokens.verify(verifier, guard, token, BODY, later), Rejection.EXPIRED);
  }

  @Test
  void aWorkloadTokenIsNeverAServiceToken() {
    ReplayGuard guard = new ReplayGuard(100, TokenProfile.DEFAULT_CLOCK_SKEW);
    TestIssuers.Pair workload = TestIssuers.workload("svc-key-1");
    String token = workload.workloadToken("wl-support-a", "tenant-acme", "run-a-0001", NOW);
    rejected(() -> ServiceTokens.verify(verifier, guard, token, BODY, NOW), Rejection.WRONG_TYPE);
  }

  @Test
  void theReplayGuardFailsClosedWhenFullAndForgetsOnlyExpiredIds() {
    ReplayGuard guard = new ReplayGuard(2, Duration.ZERO);
    assertThat(guard.firstUse("jti-aaaaaaaaaaaaaaaa", NOW.plusSeconds(10), NOW)).isTrue();
    assertThat(guard.firstUse("jti-bbbbbbbbbbbbbbbb", NOW.plusSeconds(60), NOW)).isTrue();
    assertThat(guard.firstUse("jti-cccccccccccccccc", NOW.plusSeconds(60), NOW)).isFalse();
    assertThat(guard.firstUse("jti-aaaaaaaaaaaaaaaa", NOW.plusSeconds(10), NOW)).isFalse();
    Instant later = NOW.plusSeconds(11);
    assertThat(guard.firstUse("jti-cccccccccccccccc", NOW.plusSeconds(60), later)).isTrue();
    assertThat(guard.firstUse("jti-bbbbbbbbbbbbbbbb", NOW.plusSeconds(60), later)).isFalse();
  }
}
