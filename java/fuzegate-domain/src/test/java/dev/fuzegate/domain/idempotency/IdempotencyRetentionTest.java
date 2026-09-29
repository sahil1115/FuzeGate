package dev.fuzegate.domain.idempotency;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Bounded retention and the resend window derived from the provider's key window. */
@Tag("AT-RECON-01")
class IdempotencyRetentionTest {

  private static final Instant T0 = Instant.parse("2026-09-24T10:00:00Z");

  @Test
  void resendStopsBeforeTheProviderCanForgetTheKey() {
    IdempotencyRetention retention = new IdempotencyRetention(Duration.ofDays(7));
    assertThat(retention.resendWindow()).isEqualTo(Duration.ofDays(7).minusHours(1));
    assertThat(retention.resendAllowed(T0, T0.plus(Duration.ofDays(6)))).isTrue();
    assertThat(retention.resendAllowed(T0, T0.plus(Duration.ofDays(7).minusMinutes(30)))).isFalse();
    assertThat(retention.resendAllowed(T0, T0.plus(Duration.ofDays(8)))).isFalse();
  }

  @Test
  void retentionCoversBothWindowsAndIsCapped() {
    assertThat(new IdempotencyRetention(Duration.ofHours(2)).retention())
        .isEqualTo(Duration.ofDays(2)); // caller window 24 h + 1 day margin
    assertThat(new IdempotencyRetention(Duration.ofDays(7)).retention())
        .isEqualTo(Duration.ofDays(8));
    assertThat(new IdempotencyRetention(Duration.ofDays(30)).retention())
        .isEqualTo(Duration.ofDays(31));
    for (Duration window : new Duration[] {Duration.ofHours(2), Duration.ofDays(30)}) {
      IdempotencyRetention r = new IdempotencyRetention(window);
      assertThat(r.retention()).isLessThanOrEqualTo(IdempotencyRetention.MAX_RETENTION);
      assertThat(r.retention()).isGreaterThan(r.resendWindow());
    }
  }

  @Test
  void providerWindowsOutsideTheSupportedRangeAreRefused() {
    for (Duration window :
        new Duration[] {Duration.ofMinutes(90), Duration.ofDays(31), Duration.ZERO}) {
      assertThatThrownBy(() -> new IdempotencyRetention(window))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  @Test
  void downstreamKeysAreRandomFixedFormAndRevealNothing() {
    SecureRandom random = new SecureRandom();
    Set<String> seen = new HashSet<>();
    for (int i = 0; i < 1_000; i++) {
      DownstreamKey key = DownstreamKey.generate(random);
      assertThat(DownstreamKey.FORMAT.matcher(key.value()).matches()).isTrue();
      assertThat(seen.add(key.value())).isTrue();
    }
    for (String bad : new String[] {"idem-1", "fgk-ABC", "fgk-" + "0".repeat(31), "fgk-x"}) {
      assertThatThrownBy(() -> new DownstreamKey(bad)).isInstanceOf(IllegalArgumentException.class);
    }
  }
}
