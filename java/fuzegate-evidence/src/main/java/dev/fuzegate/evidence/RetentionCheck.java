package dev.fuzegate.evidence;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Provider-neutral retention verification of an export destination: every object must carry a
 * retention of at least the evidence retention period after the export began, and the destination
 * must say honestly what it is. Passing this against {@link LocalWriteOnceSink} proves the
 * exporter's behaviour only; it is not a WORM or compliance result. A provider-specific check
 * (object-lock mode, legal hold, bucket default retention, the writer role's missing delete/bypass
 * permissions) needs the provider decision (H-8) and is BLOCKED.
 */
public final class RetentionCheck {

  /**
   * The outcome.
   *
   * @param objects objects checked
   * @param missingRetention objects without a recorded retention
   * @param tooShort objects retained less than the minimum after the export
   * @param assurance the destination's own assurance label
   * @param providerVerified whether a provider's object lock was verified (never, until H-8)
   */
  public record Result(
      int objects,
      List<String> missingRetention,
      List<String> tooShort,
      String assurance,
      boolean providerVerified) {

    public boolean passed() {
      return missingRetention.isEmpty() && tooShort.isEmpty();
    }
  }

  private RetentionCheck() {}

  /**
   * Checks that every object is retained at least {@code minimum} past {@code exportedAfter}, the
   * earliest time any of them could have been written.
   */
  public static Result verify(
      EvidenceSink sink, Duration minimum, java.time.Instant exportedAfter) {
    List<String> missing = new ArrayList<>();
    List<String> shortRetention = new ArrayList<>();
    List<String> objects = sink.list();
    for (String path : objects) {
      Optional<java.time.Instant> until = sink.retainUntil(path);
      if (until.isEmpty()) {
        missing.add(path);
      } else if (until.get().isBefore(exportedAfter.plus(minimum))) {
        shortRetention.add(path);
      }
    }
    return new Result(objects.size(), missing, shortRetention, sink.assurance(), false);
  }
}
