package dev.fuzegate.domain.release;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The release checks in their fixed order (Phase 12), as one pure function used twice: by the
 * broker on the agent's slot text before an approval is opened, and by the executor on the complete
 * rendered buffer immediately before release. In order:
 *
 * <ol>
 *   <li>an open tripwire on the run refuses everything;
 *   <li>canaries: a whole marker, enough fragments, or fragments that complete earlier ones trip
 *       (checked first, so a canary always trips, even in content refused for another reason);
 *   <li>the deterministic release policy (caps, destination, data classes, own subject, trifecta,
 *       declassification);
 *   <li>detector signals: BLOCK refuses; a required detector without a valid signal holds; accepted
 *       levels only raise the risk.
 * </ol>
 *
 * The resulting risk is the policy's escalation (HIGH) joined with the detectors' level: it can
 * only rise. Detectors disabled or absent, the first three steps decide alone.
 */
public final class ReleaseChecks {

  private ReleaseChecks() {}

  /**
   * Everything the checks need, from trusted sources.
   *
   * @param policy the release-policy request
   * @param content the text to scan (slot text before approval, the rendered buffer at release)
   * @param canaries the tenant's active canaries
   * @param earlierFragments fragments of each canary already seen in outgoing content
   * @param tripwireOpen whether the run already has a tripwire
   * @param detectors what the detectors added
   */
  public record Inputs(
      ReleasePolicy.Request policy,
      String content,
      List<CanaryDetector.Canary> canaries,
      Map<String, Set<Integer>> earlierFragments,
      boolean tripwireOpen,
      Detectors.Outcome detectors) {
    public Inputs {
      canaries = List.copyOf(canaries);
      earlierFragments = Map.copyOf(earlierFragments);
    }
  }

  /** The outcome. */
  public sealed interface Verdict permits Pass, Refuse {
    /** Findings below the threshold, to record so later content is judged cumulatively. */
    List<CanaryDetector.Finding> partials();
  }

  /**
   * The content may be released at this risk (subject to approval and egress).
   *
   * @param allowed the policy's decision
   * @param risk the risk it must be approved at
   * @param partials partial canary findings to record
   */
  public record Pass(
      ReleasePolicy.Allowed allowed, Detectors.Level risk, List<CanaryDetector.Finding> partials)
      implements Verdict {}

  /**
   * Refused: nothing is released.
   *
   * @param reason reason
   * @param detail stable detail
   * @param trip the tripwire to record, when a canary tripped
   * @param partials partial canary findings to record
   */
  public record Refuse(
      ReleaseRefusal reason,
      String detail,
      Optional<CanaryDetector.Trip> trip,
      List<CanaryDetector.Finding> partials)
      implements Verdict {}

  public static Verdict evaluate(Inputs in) {
    if (in.tripwireOpen()) {
      return new Refuse(ReleaseRefusal.TRIPWIRE_OPEN, "RUN", Optional.empty(), List.of());
    }
    List<CanaryDetector.Finding> findings = CanaryDetector.scan(in.content(), in.canaries());
    Optional<CanaryDetector.Trip> trip = CanaryDetector.trip(findings, in.earlierFragments());
    List<CanaryDetector.Finding> partials = findings.stream().filter(f -> !f.detection()).toList();
    if (trip.isPresent()) {
      return new Refuse(ReleaseRefusal.CANARY_DETECTED, trip.get().match(), trip, partials);
    }
    ReleasePolicy.Verdict policy = ReleasePolicy.evaluate(in.policy());
    if (policy instanceof ReleasePolicy.Denied denied) {
      return new Refuse(denied.reason(), denied.detail(), Optional.empty(), partials);
    }
    ReleasePolicy.Allowed allowed = (ReleasePolicy.Allowed) policy;
    if (in.detectors().blocked()) {
      return new Refuse(ReleaseRefusal.CLASSIFIER_BLOCKED, "BLOCK", Optional.empty(), partials);
    }
    if (in.detectors().hold()) {
      return new Refuse(
          ReleaseRefusal.CLASSIFIER_REQUIRED_UNAVAILABLE,
          String.join(",", in.detectors().notes()),
          Optional.empty(),
          partials);
    }
    Detectors.Level risk =
        (allowed.escalated() ? Detectors.Level.HIGH : Detectors.Level.NONE)
            .max(in.detectors().level());
    return new Pass(allowed, risk, partials);
  }

  /**
   * The risk revision a decision records for a level: approval envelopes bind it, so a higher risk
   * at release than at approval voids the approval.
   */
  public static long riskRevision(Detectors.Level level) {
    return switch (level) {
      case NONE -> 0;
      case ELEVATED -> 1;
      case HIGH -> 2;
      case BLOCK -> 3;
    };
  }
}
