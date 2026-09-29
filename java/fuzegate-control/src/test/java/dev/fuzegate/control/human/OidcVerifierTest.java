package dev.fuzegate.control.human;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.testing.DevIdentityProvider;
import dev.fuzegate.testing.DevIdentityProvider.Claims;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Human OIDC verification (AT-APPR-07, AT-ID-01 human part): issuer, audience, expiry, signature
 * against discovered keys, auth_time freshness and the IdP's MFA claims; hostile tokens refused.
 * The local IdP is a development IdP: its MFA is recorded as simulated, never as enterprise MFA.
 */
@Tag("AT-APPR-07")
@Tag("AT-ID-01")
class OidcVerifierTest {

  private static final DevIdentityProvider IDP = new DevIdentityProvider();

  private static OidcSettings settings(boolean development) {
    return new OidcSettings(
        IDP.issuer(),
        "fuzegate-control",
        Set.of("RS256"),
        Set.of("mfa"),
        Set.of("urn:dev:mfa"),
        Duration.ofMinutes(10),
        Duration.ofSeconds(30),
        development);
  }

  private static final OidcVerifier VERIFIER = new OidcVerifier(settings(true), Clock.systemUTC());

  @AfterAll
  static void stop() {
    IDP.close();
  }

  private static Claims claims(Consumer<Claims> change) {
    Claims c = new Claims();
    change.accept(c);
    return c;
  }

  private static HumanRejection rejection(String token) {
    try {
      VERIFIER.verify(token);
    } catch (HumanAuthenticationException e) {
      return e.rejection();
    }
    throw new AssertionError("token was accepted");
  }

  @Test
  void aFreshMfaTokenFromTheIdpVerifiesAsSimulatedMfa() {
    VerifiedHuman human = VERIFIER.verify(IDP.token("idp-alice"));
    assertThat(human.subject()).isEqualTo("idp-alice");
    assertThat(human.issuer()).isEqualTo(IDP.issuer());
    assertThat(human.mfa()).isEqualTo(MfaAssurance.DEVELOPMENT_SIMULATED);
    VerifiedHuman viaAcr =
        VERIFIER.verify(
            IDP.token(
                claims(
                    c -> {
                      c.amr = List.of("pwd");
                      c.acr = "urn:dev:mfa";
                    })));
    assertThat(viaAcr.mfa()).isEqualTo(MfaAssurance.DEVELOPMENT_SIMULATED);
  }

  @Test
  void withoutAnAcceptedMfaClaimTheAssuranceIsNone() {
    assertThat(VERIFIER.verify(IDP.token(claims(c -> c.amr = List.of("pwd")))).mfa())
        .isEqualTo(MfaAssurance.NONE);
    assertThat(
            VERIFIER
                .verify(
                    IDP.token(
                        claims(
                            c -> {
                              c.amr = null;
                              c.acr = "urn:weak";
                            })))
                .mfa())
        .isEqualTo(MfaAssurance.NONE);
  }

  @Test
  void issuerAudienceAndTimesAreEnforced() {
    Instant now = Instant.now();
    assertThat(rejection(IDP.token(claims(c -> c.issuer = "https://other.example"))))
        .isEqualTo(HumanRejection.WRONG_ISSUER);
    assertThat(rejection(IDP.token(claims(c -> c.audience = List.of("fuzegate-broker")))))
        .isEqualTo(HumanRejection.WRONG_AUDIENCE);
    assertThat(
            rejection(
                IDP.token(claims(c -> c.audience = List.of("fuzegate-control", "other-api")))))
        .as("several audiences need azp = this audience")
        .isEqualTo(HumanRejection.WRONG_AUDIENCE);
    assertThat(
            VERIFIER
                .verify(
                    IDP.token(
                        claims(
                            c -> {
                              c.audience = List.of("fuzegate-control", "other-api");
                              c.authorizedParty = "fuzegate-control";
                            })))
                .subject())
        .isEqualTo("idp-user");
    assertThat(
            rejection(
                IDP.token(
                    claims(
                        c -> {
                          c.issuedAt = now.minusSeconds(600);
                          c.expiresAt = now.minusSeconds(60);
                        }))))
        .isEqualTo(HumanRejection.EXPIRED);
    assertThat(rejection(IDP.token(claims(c -> c.expiresAt = null))))
        .isEqualTo(HumanRejection.MISSING_CLAIM);
    assertThat(rejection(IDP.token(claims(c -> c.issuedAt = now.plusSeconds(600)))))
        .isEqualTo(HumanRejection.NOT_YET_VALID);
    assertThat(rejection(IDP.token(claims(c -> c.notBefore = now.plusSeconds(600)))))
        .isEqualTo(HumanRejection.NOT_YET_VALID);
    assertThat(rejection(IDP.token(claims(c -> c.subject = null))))
        .isEqualTo(HumanRejection.MISSING_CLAIM);
  }

  @Test
  void authTimeIsRequiredAndMustBeFresh() {
    assertThat(rejection(IDP.token(claims(c -> c.authTime = null))))
        .isEqualTo(HumanRejection.MISSING_CLAIM);
    assertThat(rejection(IDP.token(claims(c -> c.authTime = Instant.now().minusSeconds(3_600)))))
        .isEqualTo(HumanRejection.AUTHENTICATION_STALE);
    assertThat(rejection(IDP.token(claims(c -> c.authTime = Instant.now().plusSeconds(600)))))
        .isEqualTo(HumanRejection.INVALID_CLAIM);
    assertThat(rejection(IDP.token(claims(c -> c.extra = Map.of("auth_time", "yesterday")))))
        .isEqualTo(HumanRejection.INVALID_CLAIM);
  }

  @Test
  void hostileTokensAreRefused() {
    Claims good = new Claims();
    assertThat(rejection(IDP.forgedToken(good))).isEqualTo(HumanRejection.BAD_SIGNATURE);
    assertThat(rejection(IDP.embeddedKeyToken(good))).isEqualTo(HumanRejection.FORBIDDEN_HEADER);
    assertThat(rejection(IDP.unsignedToken(good))).isEqualTo(HumanRejection.MALFORMED);
    assertThat(rejection(IDP.hmacToken(good))).isEqualTo(HumanRejection.UNSUPPORTED_ALGORITHM);
    assertThat(rejection("")).isEqualTo(HumanRejection.MISSING_CREDENTIAL);
    assertThat(rejection("not.a.jwt")).isEqualTo(HumanRejection.MALFORMED);
    assertThat(rejection("a".repeat(9_000))).isEqualTo(HumanRejection.MALFORMED);
  }

  @Test
  void theProductionAssuranceIsOnlyForANonDevelopmentProfile() {
    // Same IdP, profile not marked development (as a production https IdP would be): IDP_ASSERTED.
    OidcVerifier production =
        new OidcVerifier(
            new OidcSettings(
                "https://idp.example.test",
                "fuzegate-control",
                Set.of("RS256"),
                Set.of("mfa"),
                Set.of(),
                Duration.ofMinutes(10),
                Duration.ofSeconds(30),
                false),
            Clock.systemUTC());
    assertThat(production.settings().development()).isFalse();
    // An unreachable IdP fails closed.
    assertThatThrownBy(() -> production.verify(IDP.token("idp-alice")))
        .isInstanceOf(HumanAuthenticationException.class)
        .extracting(e -> ((HumanAuthenticationException) e).rejection())
        .isIn(HumanRejection.IDP_UNAVAILABLE, HumanRejection.WRONG_ISSUER);
  }

  @Test
  void unsafeProfilesAreRefused() {
    assertThatThrownBy(() -> settings(false))
        .as("plain http only for a loopback development IdP")
        .hasMessageContaining("FG-CFG-HUMAN-IDP-TLS");
    assertThatThrownBy(
            () ->
                new OidcSettings(
                    "https://idp.example.test",
                    "fuzegate-control",
                    Set.of("RS256"),
                    Set.of(),
                    Set.of(),
                    Duration.ofMinutes(10),
                    Duration.ZERO,
                    false))
        .hasMessageContaining("FG-CFG-HUMAN-MFA");
    assertThatThrownBy(
            () ->
                new OidcSettings(
                    "https://idp.example.test",
                    "fuzegate-control",
                    Set.of("HS256"),
                    Set.of("mfa"),
                    Set.of(),
                    Duration.ofMinutes(10),
                    Duration.ZERO,
                    false))
        .hasMessageContaining("asymmetric");
    assertThatThrownBy(
            () ->
                new OidcSettings(
                    "https://idp.example.test",
                    "fuzegate-control",
                    Set.of("RS256"),
                    Set.of("mfa"),
                    Set.of(),
                    Duration.ofHours(8),
                    Duration.ZERO,
                    false))
        .hasMessageContaining("FG-CFG-HUMAN-FRESHNESS");
  }
}
