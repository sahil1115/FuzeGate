package dev.fuzegate.domain.release;

import java.time.Duration;
import java.util.Optional;

/**
 * Cumulative egress limits (Phase 12, source plan sections 9 and 10: "cumulative bytes and
 * fragments across workflows, agents, destinations, and long windows"). A release is admitted only
 * when every window stays within its limit after adding it. Windows are rolling (a limit cannot be
 * reset by waiting for midnight) and include a 30-day window per recipient and per tenant, so slow
 * exfiltration spread over many small releases is bounded too. Sensitive bytes (agent-authored text
 * from a run in the trifecta state) have their own, lower run limit.
 *
 * @param runBytes all bytes one run may release (cumulative)
 * @param runReleases releases one run may make (cumulative)
 * @param runSensitiveBytes sensitive bytes one run may release (cumulative)
 * @param taskBytes all bytes the task's lineage may release (cumulative, across runs)
 * @param recipientBytesHour bytes to one recipient in any hour
 * @param recipientBytesDay bytes to one recipient in any 24 hours
 * @param recipientBytes30Days bytes to one recipient in any 30 days
 * @param recipientReleasesDay releases to one recipient in any 24 hours
 * @param tenantBytesDay bytes the tenant releases in any 24 hours
 * @param tenantBytes30Days bytes the tenant releases in any 30 days
 */
public record EgressLimits(
    long runBytes,
    long runReleases,
    long runSensitiveBytes,
    long taskBytes,
    long recipientBytesHour,
    long recipientBytesDay,
    long recipientBytes30Days,
    long recipientReleasesDay,
    long tenantBytesDay,
    long tenantBytes30Days) {

  public static final Duration HOUR = Duration.ofHours(1);
  public static final Duration DAY = Duration.ofHours(24);
  public static final Duration THIRTY_DAYS = Duration.ofDays(30);

  /** The pilot's synthetic defaults (per tenant; operators narrow them). */
  public static final EgressLimits PILOT =
      new EgressLimits(
          32 * 1024,
          8,
          8 * 1024,
          64 * 1024,
          16 * 1024,
          32 * 1024,
          256 * 1024,
          10,
          1024 * 1024,
          16 * 1024 * 1024);

  public EgressLimits {
    long[] all = {
      runBytes,
      runReleases,
      runSensitiveBytes,
      taskBytes,
      recipientBytesHour,
      recipientBytesDay,
      recipientBytes30Days,
      recipientReleasesDay,
      tenantBytesDay,
      tenantBytes30Days
    };
    for (long v : all) {
      if (v < 0) {
        throw new IllegalArgumentException("egress limits are not negative");
      }
    }
  }

  /**
   * What has already been released in each window (from the durable release log).
   *
   * @param runBytes bytes this run released
   * @param runReleases releases this run made
   * @param runSensitiveBytes sensitive bytes this run released
   * @param taskBytes bytes the task lineage released
   * @param recipientBytesHour bytes to this recipient in the last hour
   * @param recipientBytesDay bytes to this recipient in the last 24 hours
   * @param recipientBytes30Days bytes to this recipient in the last 30 days
   * @param recipientReleasesDay releases to this recipient in the last 24 hours
   * @param tenantBytesDay bytes the tenant released in the last 24 hours
   * @param tenantBytes30Days bytes the tenant released in the last 30 days
   */
  public record Usage(
      long runBytes,
      long runReleases,
      long runSensitiveBytes,
      long taskBytes,
      long recipientBytesHour,
      long recipientBytesDay,
      long recipientBytes30Days,
      long recipientReleasesDay,
      long tenantBytesDay,
      long tenantBytes30Days) {

    public static final Usage NONE = new Usage(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  }

  /** The window a release would overflow. */
  public enum Window {
    RUN_BYTES,
    RUN_RELEASES,
    RUN_SENSITIVE_BYTES,
    TASK_BYTES,
    RECIPIENT_HOUR,
    RECIPIENT_DAY,
    RECIPIENT_30_DAYS,
    RECIPIENT_RELEASES_DAY,
    TENANT_DAY,
    TENANT_30_DAYS
  }

  /**
   * The first window this release would overflow, or empty when it fits every one.
   *
   * @param usage what the windows already hold
   * @param bytes bytes of this release
   * @param sensitive whether they count as sensitive
   */
  public Optional<Window> exceeded(Usage usage, long bytes, boolean sensitive) {
    if (bytes < 0) {
      return Optional.of(Window.RUN_BYTES);
    }
    long sensitiveBytes = sensitive ? bytes : 0;
    if (over(usage.runBytes(), bytes, runBytes)) {
      return Optional.of(Window.RUN_BYTES);
    }
    if (over(usage.runReleases(), 1, runReleases)) {
      return Optional.of(Window.RUN_RELEASES);
    }
    if (over(usage.runSensitiveBytes(), sensitiveBytes, runSensitiveBytes)) {
      return Optional.of(Window.RUN_SENSITIVE_BYTES);
    }
    if (over(usage.taskBytes(), bytes, taskBytes)) {
      return Optional.of(Window.TASK_BYTES);
    }
    if (over(usage.recipientBytesHour(), bytes, recipientBytesHour)) {
      return Optional.of(Window.RECIPIENT_HOUR);
    }
    if (over(usage.recipientBytesDay(), bytes, recipientBytesDay)) {
      return Optional.of(Window.RECIPIENT_DAY);
    }
    if (over(usage.recipientBytes30Days(), bytes, recipientBytes30Days)) {
      return Optional.of(Window.RECIPIENT_30_DAYS);
    }
    if (over(usage.recipientReleasesDay(), 1, recipientReleasesDay)) {
      return Optional.of(Window.RECIPIENT_RELEASES_DAY);
    }
    if (over(usage.tenantBytesDay(), bytes, tenantBytesDay)) {
      return Optional.of(Window.TENANT_DAY);
    }
    if (over(usage.tenantBytes30Days(), bytes, tenantBytes30Days)) {
      return Optional.of(Window.TENANT_30_DAYS);
    }
    return Optional.empty();
  }

  private static boolean over(long used, long adding, long limit) {
    return used < 0 || adding > limit || used > limit - adding;
  }
}
