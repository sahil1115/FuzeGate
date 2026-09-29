package dev.fuzegate.control.human;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.testing.DevIdentityProvider;
import dev.fuzegate.testing.DevIdentityProvider.Claims;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.lifecycle.AfterContainer;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint C1: human OIDC claims, expiry, clock skew and MFA (AT-APPR-07, AT-ID-01), against an
 * oracle restated from ADR-0012 with a fixed verifier clock. Token times are whole seconds (JWT
 * NumericDate), offsets are chosen around every boundary (skew 30 s, maximum authentication age 10
 * min), and the expected answer is computed independently of {@link OidcVerifier}.
 *
 * <p>The local IdP is a development IdP: whatever MFA claims it signs are recorded as {@link
 * MfaAssurance#DEVELOPMENT_SIMULATED}, never as enterprise MFA. Enterprise MFA with the production
 * IdP remains BLOCKED (H-6); nothing here verifies it.
 */
@Tag("AT-APPR-07")
@Tag("AT-ID-01")
class OidcClaimsPropertiesTest {

  private static final String ZERO_WIDTH_SPACE = String.valueOf((char) 0x200B);
  private static final DevIdentityProvider IDP = new DevIdentityProvider();
  private static final Instant NOW = Instant.parse("2026-09-26T12:00:00Z");
  private static final Duration SKEW = Duration.ofSeconds(30);
  private static final Duration MAX_AGE = Duration.ofMinutes(10);

  private static OidcVerifier verifier(Set<String> amr, Set<String> acr) {
    return new OidcVerifier(
        new OidcSettings(
            IDP.issuer(), "fuzegate-control", Set.of("RS256"), amr, acr, MAX_AGE, SKEW, true),
        Clock.fixed(NOW, ZoneOffset.UTC));
  }

  private static final OidcVerifier VERIFIER =
      verifier(Set.of("mfa", "hwk"), Set.of("urn:dev:mfa"));

  @AfterContainer
  static void stop() {
    IDP.close();
  }

  /**
   * Times relative to the verifier's clock, in seconds.
   *
   * @param iat issued-at offset
   * @param exp expiry offset
   * @param nbf not-before offset, if present
   * @param auth auth_time offset, if present
   */
  record Times(long iat, long exp, Optional<Long> nbf, Optional<Long> auth) {}

  /** The oracle: the first failing rule in ADR-0012 order, or empty when the token is accepted. */
  static Optional<HumanRejection> expected(Times t) {
    long skew = SKEW.toSeconds();
    if (!(0 < t.exp() + skew)) {
      return Optional.of(HumanRejection.EXPIRED);
    }
    if (t.iat() > skew || t.exp() <= t.iat()) {
      return Optional.of(HumanRejection.NOT_YET_VALID);
    }
    if (t.nbf().isPresent() && t.nbf().get() > skew) {
      return Optional.of(HumanRejection.NOT_YET_VALID);
    }
    if (t.auth().isEmpty()) {
      return Optional.of(HumanRejection.MISSING_CLAIM);
    }
    if (t.auth().get() > skew) {
      return Optional.of(HumanRejection.INVALID_CLAIM);
    }
    if (t.auth().get() + MAX_AGE.toSeconds() + skew < 0) {
      return Optional.of(HumanRejection.AUTHENTICATION_STALE);
    }
    return Optional.empty();
  }

  private static Optional<HumanRejection> actual(OidcVerifier verifier, Claims claims) {
    try {
      verifier.verify(IDP.token(claims));
      return Optional.empty();
    } catch (HumanAuthenticationException e) {
      return Optional.of(e.rejection());
    }
  }

  @Property(tries = 1_500, seed = "20260926801")
  void expiryIssueNotBeforeAndAuthTimeFollowTheSkewRules(@ForAll("times") Times t) {
    Claims c = new Claims();
    c.issuedAt = NOW.plusSeconds(t.iat());
    c.expiresAt = NOW.plusSeconds(t.exp());
    c.notBefore = t.nbf().map(NOW::plusSeconds).orElse(null);
    c.authTime = t.auth().map(NOW::plusSeconds).orElse(null);
    assertThat(actual(VERIFIER, c)).as("%s", t).isEqualTo(expected(t));
  }

  @Provide
  Arbitrary<Times> times() {
    // Offsets cluster around each boundary: skew, maximum age plus skew, and zero.
    Arbitrary<Long> near =
        Arbitraries.oneOf(
            Arbitraries.longs().between(-40, 40),
            Arbitraries.longs().between(-640, -620),
            Arbitraries.longs().between(-3_700, 3_700));
    return near.list()
        .ofSize(4)
        .flatMap(
            v ->
                Arbitraries.of(true, false)
                    .list()
                    .ofSize(2)
                    .map(
                        present ->
                            new Times(
                                v.get(0),
                                v.get(1),
                                present.get(0) ? Optional.of(v.get(2)) : Optional.empty(),
                                present.get(1) ? Optional.of(v.get(3)) : Optional.empty())));
  }

  /**
   * MFA assurance comes only from the configured amr or acr values, and a development IdP's claims
   * are only ever DEVELOPMENT_SIMULATED. No combination of other values, look-alike spellings or
   * claim placements asserts MFA.
   */
  @Property(tries = 1_000, seed = "20260926802")
  void mfaComesOnlyFromTheConfiguredClaims(
      @ForAll("amrs") List<String> amr, @ForAll("acrs") Optional<String> acr) {
    Claims c = new Claims();
    c.issuedAt = NOW.minusSeconds(5);
    c.expiresAt = NOW.plusSeconds(300);
    c.authTime = NOW.minusSeconds(5);
    c.amr = amr.isEmpty() ? null : amr;
    c.acr = acr.orElse(null);
    boolean asserted =
        amr.stream().anyMatch(Set.of("mfa", "hwk")::contains)
            || acr.filter("urn:dev:mfa"::equals).isPresent();
    VerifiedHuman human = VERIFIER.verify(IDP.token(c));
    assertThat(human.mfa())
        .isEqualTo(asserted ? MfaAssurance.DEVELOPMENT_SIMULATED : MfaAssurance.NONE);
    assertThat(human.mfa()).isNotEqualTo(MfaAssurance.IDP_ASSERTED);
  }

  @Provide
  Arbitrary<List<String>> amrs() {
    return Arbitraries.of(
            "pwd", "mfa", "MFA", "mfa ", "otp", "hwk", "sms", "Mfa", "m" + ZERO_WIDTH_SPACE + "fa")
        .list()
        .ofMaxSize(3);
  }

  @Provide
  Arbitrary<Optional<String>> acrs() {
    return Arbitraries.of("urn:dev:mfa", "urn:dev:MFA", "urn:dev:mfa:weak", "urn:weak", "mfa")
        .optional(0.5);
  }
}
