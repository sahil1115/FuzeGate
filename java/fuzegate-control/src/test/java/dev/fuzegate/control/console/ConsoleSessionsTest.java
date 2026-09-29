package dev.fuzegate.control.console;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.control.human.MfaAssurance;
import dev.fuzegate.control.human.VerifiedHuman;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Console sessions never outlive what the IdP token itself would allow, keep CSRF proof separate
 * from the cookie, and fail closed at capacity (Phase 13, ADR-0019).
 */
@Tag("AT-APPR-07")
class ConsoleSessionsTest {

  private static final Instant T0 = Instant.parse("2026-09-28T10:00:00Z");

  private static ConsoleSessions sessions(int max) {
    return new ConsoleSessions(
        new ConsoleSessions.Settings(
            Duration.ofMinutes(15), Duration.ofMinutes(30), Duration.ofMinutes(10), max));
  }

  private static VerifiedHuman human(Instant authTime, Instant expiresAt) {
    return new VerifiedHuman(
        "https://idp.test", "sub-alice", authTime, MfaAssurance.DEVELOPMENT_SIMULATED, expiresAt);
  }

  @Test
  void aSessionEndsAtTheEarliestOfTokenExpiryAuthAgeAndLifetime() {
    ConsoleSessions s = sessions(10);
    // The token expires in five minutes: so does the session.
    var byToken = s.create(human(T0, T0.plusSeconds(300)), T0).orElseThrow();
    assertThat(byToken.session().expiresAt()).isEqualTo(T0.plusSeconds(300));
    assertThat(s.find(byToken.cookieValue(), T0.plusSeconds(299))).isPresent();
    assertThat(s.find(byToken.cookieValue(), T0.plusSeconds(300))).isEmpty();
    // Authenticated eight minutes ago with a ten-minute maximum age: two minutes left.
    var byAuthAge = s.create(human(T0.minusSeconds(480), T0.plusSeconds(3_600)), T0).orElseThrow();
    assertThat(byAuthAge.session().expiresAt()).isEqualTo(T0.plusSeconds(120));
    assertThat(s.find(byAuthAge.cookieValue(), T0.plusSeconds(121))).isEmpty();
    // A token already older than the maximum authentication age starts nothing.
    assertThat(s.create(human(T0.minusSeconds(601), T0.plusSeconds(3_600)), T0)).isEmpty();
    assertThat(s.create(human(T0, T0), T0)).isEmpty();
  }

  @Test
  void anIdleSessionExpiresAndUseKeepsItAlive() {
    ConsoleSessions s =
        new ConsoleSessions(
            new ConsoleSessions.Settings(
                Duration.ofMinutes(5), Duration.ofHours(1), Duration.ofHours(1), 10));
    var created = s.create(human(T0, T0.plusSeconds(7_200)), T0).orElseThrow();
    assertThat(s.find(created.cookieValue(), T0.plusSeconds(290))).isPresent();
    assertThat(s.find(created.cookieValue(), T0.plusSeconds(580))).isPresent();
    assertThat(s.find(created.cookieValue(), T0.plusSeconds(881))).isEmpty();
    // Once removed it stays gone.
    assertThat(s.find(created.cookieValue(), T0.plusSeconds(882))).isEmpty();
    assertThat(s.size()).isZero();
  }

  @Test
  void csrfProofIsSeparateFromTheCookieAndComparedExactly() {
    ConsoleSessions s = sessions(10);
    var a = s.create(human(T0, T0.plusSeconds(300)), T0).orElseThrow();
    var b = s.create(human(T0, T0.plusSeconds(300)), T0).orElseThrow();
    assertThat(a.cookieValue()).isNotEqualTo(a.session().csrfToken());
    assertThat(a.cookieValue()).hasSizeGreaterThanOrEqualTo(43);
    assertThat(a.session().csrfMatches(a.session().csrfToken())).isTrue();
    assertThat(a.session().csrfMatches(b.session().csrfToken())).isFalse();
    assertThat(a.session().csrfMatches(a.cookieValue())).isFalse();
    assertThat(a.session().csrfMatches(null)).isFalse();
    assertThat(a.session().csrfMatches("")).isFalse();
    assertThat(a.session().csrfMatches(a.session().csrfToken() + "x")).isFalse();
  }

  @Test
  void unknownOversizedAndDestroyedCookiesFindNothing() {
    ConsoleSessions s = sessions(10);
    var a = s.create(human(T0, T0.plusSeconds(300)), T0).orElseThrow();
    assertThat(s.find(null, T0)).isEmpty();
    assertThat(s.find("", T0)).isEmpty();
    assertThat(s.find("x".repeat(129), T0)).isEmpty();
    assertThat(s.find(a.session().csrfToken(), T0)).isEmpty();
    s.destroy(a.cookieValue());
    assertThat(s.find(a.cookieValue(), T0)).isEmpty();
  }

  @Test
  void capacityRefusesNewSessionsWithoutEvictingLiveOnes() {
    ConsoleSessions s = sessions(2);
    var a = s.create(human(T0, T0.plusSeconds(300)), T0).orElseThrow();
    var b = s.create(human(T0, T0.plusSeconds(300)), T0).orElseThrow();
    assertThatThrownBy(() -> s.create(human(T0, T0.plusSeconds(300)), T0))
        .isInstanceOf(ConsoleSessions.CapacityException.class);
    assertThat(s.find(a.cookieValue(), T0)).isPresent();
    assertThat(s.find(b.cookieValue(), T0)).isPresent();
    // Expired sessions are purged to make room; live ones never are.
    assertThat(s.create(human(T0.plusSeconds(301), T0.plusSeconds(900)), T0.plusSeconds(301)))
        .isPresent();
    assertThatThrownBy(
            () ->
                new ConsoleSessions.Settings(
                    Duration.ZERO, Duration.ofMinutes(1), Duration.ofMinutes(1), 1))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
