package dev.fuzegate.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jwt.JWTClaimsSet;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.Random;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.constraints.IntRange;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint A1 identity properties (AT-ID-01). Time is injected only through the explicit {@code
 * now} argument of {@link TokenVerifier#verify}; nothing reads a hidden clock.
 */
@Tag("AT-ID-01")
@Tag("INV-03")
@SuppressWarnings("JavaUtilDate")
class TokenVerifierPropertiesTest {

  private static final Instant NOW = Instant.parse("2026-09-23T10:00:00Z");
  private static final String CHARS =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";

  private final TestIssuers.Pair pair = TestIssuers.workload("wl-key-1");
  private final TokenVerifier verifier =
      new TokenVerifier(pair.profile(), pair.trustRoot(), WorkloadIdentity.CLAIMS);
  private final String token = pair.workloadToken("wl-support-a", "tenant-acme", "run-a-0001", NOW);
  private final WorkloadIdentity genuine = WorkloadIdentity.from(verifier.verify(token, NOW));

  /** A single-character change anywhere never yields a different accepted identity. */
  @Property(tries = 3000)
  void aMutatedTokenNeverVerifiesToADifferentIdentity(@ForAll Random random) {
    char[] chars = token.toCharArray();
    int position = random.nextInt(chars.length);
    char replacement = CHARS.charAt(random.nextInt(CHARS.length()));
    chars[position] = replacement;
    String mutated = new String(chars);
    try {
      WorkloadIdentity identity = WorkloadIdentity.from(verifier.verify(mutated, NOW));
      // Base64url has unused trailing bits: a change that decodes to the same bytes may verify,
      // but only to exactly the same identity.
      assertThat(identity).isEqualTo(genuine);
    } catch (IdentityRejectedException expected) {
      assertThat(expected.rejection()).isNotNull();
    }
  }

  private JWTClaimsSet.Builder claims(Instant issuedAt, Instant expiresAt) {
    return new JWTClaimsSet.Builder()
        .issuer(TestIssuers.WORKLOAD_ISSUER)
        .subject("wl-support-a")
        .audience(TokenProfile.WORKLOAD_AUDIENCE)
        .jwtID("jti-0123456789abcdef")
        .issueTime(Date.from(issuedAt))
        .expirationTime(Date.from(expiresAt))
        .claim(WorkloadIdentity.CLAIM_TENANT, "tenant-acme")
        .claim(WorkloadIdentity.CLAIM_RUN, "run-a-0001");
  }

  @Property(tries = 300)
  void expiryHonoursExactlyTheConfiguredSkew(@ForAll @IntRange(min = 1, max = 600) int lifetime) {
    Instant iat = NOW;
    Instant exp = NOW.plusSeconds(lifetime);
    String t = pair.issuer().sign(TokenProfile.WORKLOAD_TYPE, claims(iat, exp).build());
    Duration skew = pair.profile().clockSkew();
    assertThat(verifier.verify(t, exp.plus(skew).minusMillis(1)).subject())
        .isEqualTo("wl-support-a");
    assertThatThrownBy(() -> verifier.verify(t, exp.plus(skew)))
        .isInstanceOfSatisfying(
            IdentityRejectedException.class,
            e -> assertThat(e.rejection()).isEqualTo(Rejection.EXPIRED));
  }

  @Test
  void issueTimeAndLifetimeBoundariesAreExact() {
    Duration skew = pair.profile().clockSkew();
    Duration max = pair.profile().maxLifetime();
    String future =
        pair.issuer()
            .sign(
                TokenProfile.WORKLOAD_TYPE,
                claims(NOW.plus(skew).plusSeconds(1), NOW.plus(skew).plusSeconds(60)).build());
    assertThatThrownBy(() -> verifier.verify(future, NOW))
        .isInstanceOfSatisfying(
            IdentityRejectedException.class,
            e -> assertThat(e.rejection()).isEqualTo(Rejection.NOT_YET_VALID));
    String withinSkew =
        pair.issuer()
            .sign(TokenProfile.WORKLOAD_TYPE, claims(NOW.plus(skew), NOW.plusSeconds(120)).build());
    assertThat(verifier.verify(withinSkew, NOW).subject()).isEqualTo("wl-support-a");

    String exactlyMax =
        pair.issuer().sign(TokenProfile.WORKLOAD_TYPE, claims(NOW, NOW.plus(max)).build());
    assertThat(verifier.verify(exactlyMax, NOW).subject()).isEqualTo("wl-support-a");
    String overMax =
        pair.issuer()
            .sign(TokenProfile.WORKLOAD_TYPE, claims(NOW, NOW.plus(max).plusSeconds(1)).build());
    assertThatThrownBy(() -> verifier.verify(overMax, NOW))
        .isInstanceOfSatisfying(
            IdentityRejectedException.class,
            e -> assertThat(e.rejection()).isEqualTo(Rejection.LIFETIME_TOO_LONG));
  }

  @Test
  void theIssuerRefusesToMintBeyondTheProfileAndVerificationIgnoresTheCallerClock() {
    // A token minted with a far-future "now" by a caller cannot be accepted today.
    String minted =
        pair.issuer()
            .issue(
                pair.profile(),
                "wl-support-a",
                Duration.ofMinutes(5),
                Map.of(
                    WorkloadIdentity.CLAIM_TENANT, "tenant-acme",
                    WorkloadIdentity.CLAIM_RUN, "run-a-0001"),
                NOW.plus(Duration.ofDays(1)));
    assertThatThrownBy(() -> verifier.verify(minted, NOW))
        .isInstanceOfSatisfying(
            IdentityRejectedException.class,
            e -> assertThat(e.rejection()).isEqualTo(Rejection.NOT_YET_VALID));
  }
}
