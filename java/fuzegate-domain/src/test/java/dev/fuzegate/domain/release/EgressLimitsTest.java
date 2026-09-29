package dev.fuzegate.domain.release;

import static org.assertj.core.api.Assertions.assertThat;

import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.constraints.LongRange;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Phase 12: cumulative egress windows, rolling and long, per run, task, recipient and tenant. */
@Tag("AT-REL-03")
class EgressLimitsTest {

  private static final EgressLimits L =
      new EgressLimits(1_000, 3, 200, 2_000, 400, 800, 5_000, 4, 10_000, 50_000);

  private static EgressLimits.Usage usage(
      long run,
      long releases,
      long sensitive,
      long task,
      long hour,
      long day,
      long days30,
      long releasesDay,
      long tenantDay,
      long tenant30) {
    return new EgressLimits.Usage(
        run, releases, sensitive, task, hour, day, days30, releasesDay, tenantDay, tenant30);
  }

  @Test
  void aReleaseThatFitsEveryWindowIsAdmitted() {
    assertThat(L.exceeded(EgressLimits.Usage.NONE, 400, false)).isEmpty();
    assertThat(L.exceeded(EgressLimits.Usage.NONE, 150, true)).isEmpty();
  }

  @Test
  void eachWindowBindsOnItsOwn() {
    assertThat(L.exceeded(usage(900, 0, 0, 0, 0, 0, 0, 0, 0, 0), 101, false))
        .contains(EgressLimits.Window.RUN_BYTES);
    assertThat(L.exceeded(usage(0, 3, 0, 0, 0, 0, 0, 0, 0, 0), 1, false))
        .contains(EgressLimits.Window.RUN_RELEASES);
    assertThat(L.exceeded(usage(0, 0, 150, 0, 0, 0, 0, 0, 0, 0), 60, true))
        .contains(EgressLimits.Window.RUN_SENSITIVE_BYTES);
    // The same bytes are fine when not sensitive.
    assertThat(L.exceeded(usage(0, 0, 150, 0, 0, 0, 0, 0, 0, 0), 60, false)).isEmpty();
    assertThat(L.exceeded(usage(0, 0, 0, 1_950, 0, 0, 0, 0, 0, 0), 60, false))
        .contains(EgressLimits.Window.TASK_BYTES);
    assertThat(L.exceeded(usage(0, 0, 0, 0, 390, 0, 0, 0, 0, 0), 11, false))
        .contains(EgressLimits.Window.RECIPIENT_HOUR);
    assertThat(L.exceeded(usage(0, 0, 0, 0, 0, 790, 0, 0, 0, 0), 11, false))
        .contains(EgressLimits.Window.RECIPIENT_DAY);
    // Slow exfiltration: small releases spread over weeks still meet the 30-day window.
    assertThat(L.exceeded(usage(0, 0, 0, 0, 0, 0, 4_995, 0, 0, 0), 6, false))
        .contains(EgressLimits.Window.RECIPIENT_30_DAYS);
    assertThat(L.exceeded(usage(0, 0, 0, 0, 0, 0, 0, 4, 0, 0), 1, false))
        .contains(EgressLimits.Window.RECIPIENT_RELEASES_DAY);
    assertThat(L.exceeded(usage(0, 0, 0, 0, 0, 0, 0, 0, 9_990, 0), 11, false))
        .contains(EgressLimits.Window.TENANT_DAY);
    assertThat(L.exceeded(usage(0, 0, 0, 0, 0, 0, 0, 0, 0, 49_990), 11, false))
        .contains(EgressLimits.Window.TENANT_30_DAYS);
  }

  @Test
  void corruptUsageFailsClosed() {
    assertThat(L.exceeded(usage(-1, 0, 0, 0, 0, 0, 0, 0, 0, 0), 1, false)).isPresent();
    assertThat(L.exceeded(EgressLimits.Usage.NONE, -1, false)).isPresent();
  }

  /** No sequence of admitted releases can take a window past its limit (no overflow either). */
  @Property
  void admittedReleasesNeverExceedTheRunLimit(
      @ForAll @LongRange(min = 0, max = Long.MAX_VALUE / 2) long used,
      @ForAll @LongRange(min = 0, max = Long.MAX_VALUE / 2) long bytes) {
    EgressLimits.Usage u = usage(used, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    EgressLimits wide =
        new EgressLimits(
            1_000,
            1_000,
            1_000_000,
            Long.MAX_VALUE,
            Long.MAX_VALUE,
            Long.MAX_VALUE,
            Long.MAX_VALUE,
            1_000,
            Long.MAX_VALUE,
            Long.MAX_VALUE);
    if (wide.exceeded(u, bytes, false).isEmpty()) {
      assertThat(used + bytes).isLessThanOrEqualTo(1_000);
    }
  }
}
