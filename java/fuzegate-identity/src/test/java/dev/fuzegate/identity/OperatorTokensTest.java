package dev.fuzegate.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.ECKey;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 11 operator tokens for the supervisor: bound to one method, path and body, single use,
 * supervisor audience and operator type only. A service token (broker or supervisor) or a token of
 * another audience is never an operator token.
 */
@Tag("AT-KILL-04")
@Tag("ADV-10")
class OperatorTokensTest {

  private static final String ISSUER = "https://operators.test";
  private static final Instant NOW = Instant.parse("2026-09-27T12:00:00Z");
  private static final byte[] BODY = "{\"tenant_id\":\"t\"}".getBytes(StandardCharsets.UTF_8);

  private final ECKey key = SigningKeys.generate("op-k1");
  private final TokenIssuer issuer = new TokenIssuer(key, ISSUER);
  private final TokenVerifier verifier =
      new TokenVerifier(
          TokenProfile.operator(ISSUER),
          TrustRoot.parse(SigningKeys.publicJwkSet(key)),
          OperatorTokens.CLAIMS);

  private VerifiedToken verify(String token, String method, String path, byte[] body) {
    return OperatorTokens.verify(
        verifier, new ReplayGuard(100, Duration.ofSeconds(30)), token, method, path, body, NOW);
  }

  private static void rejected(Runnable call, Rejection expected) {
    assertThatThrownBy(call::run)
        .isInstanceOfSatisfying(
            IdentityRejectedException.class, e -> assertThat(e.rejection()).isEqualTo(expected));
  }

  @Test
  void aTokenIsBoundToItsRequestAndUsableOnce() {
    String token = OperatorTokens.issue(issuer, "alice", "POST", "/v1/admin/kills", BODY, NOW);
    ReplayGuard guard = new ReplayGuard(100, Duration.ofSeconds(30));
    assertThat(
            OperatorTokens.verify(verifier, guard, token, "POST", "/v1/admin/kills", BODY, NOW)
                .subject())
        .isEqualTo("alice");
    rejected(
        () -> OperatorTokens.verify(verifier, guard, token, "POST", "/v1/admin/kills", BODY, NOW),
        Rejection.REVOKED);
    rejected(() -> verify(token, "POST", "/v1/admin/recoveries", BODY), Rejection.BINDING_MISMATCH);
    rejected(() -> verify(token, "GET", "/v1/admin/kills", BODY), Rejection.BINDING_MISMATCH);
    rejected(
        () -> verify(token, "POST", "/v1/admin/kills", "{}".getBytes(StandardCharsets.UTF_8)),
        Rejection.BINDING_MISMATCH);
  }

  @Test
  void serviceAndOtherAudienceTokensAreNotOperatorTokens() {
    TokenIssuer sameKey = new TokenIssuer(key, ISSUER);
    String brokerToken = ServiceTokens.issue(sameKey, BODY, NOW);
    rejected(() -> verify(brokerToken, "POST", "/v1/admin/kills", BODY), Rejection.WRONG_TYPE);
    String supervisorToken =
        ServiceTokens.issue(
            sameKey,
            TokenProfile.supervisorService(ISSUER),
            ServiceTokens.SUPERVISOR_SUBJECT,
            BODY,
            NOW);
    rejected(() -> verify(supervisorToken, "POST", "/v1/admin/kills", BODY), Rejection.WRONG_TYPE);
    TokenIssuer other = new TokenIssuer(SigningKeys.generate("op-k1"), ISSUER);
    String forged = OperatorTokens.issue(other, "alice", "POST", "/v1/admin/kills", BODY, NOW);
    rejected(() -> verify(forged, "POST", "/v1/admin/kills", BODY), Rejection.BAD_SIGNATURE);
    String expired =
        OperatorTokens.issue(
            issuer, "alice", "POST", "/v1/admin/kills", BODY, NOW.minus(Duration.ofMinutes(10)));
    rejected(() -> verify(expired, "POST", "/v1/admin/kills", BODY), Rejection.EXPIRED);
  }

  @Test
  void theRequestBindingIsABoundedClaimValue() {
    assertThat(OperatorTokens.request("POST", "/v1/admin/kills")).isEqualTo("POST:/v1/admin/kills");
    assertThatThrownBy(() -> OperatorTokens.request("DELETE", "/v1/admin/kills"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> OperatorTokens.request("POST", "/v1/admin/kills?x=1"))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
