package dev.fuzegate.executor.release;

import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.release.CanaryDetector;
import dev.fuzegate.domain.release.Detectors;
import dev.fuzegate.domain.release.ReleaseChecks;
import dev.fuzegate.domain.release.ReleasePolicy;
import dev.fuzegate.domain.release.ReleaseRefusal;
import dev.fuzegate.domain.release.ReplyRenderer;
import dev.fuzegate.domain.release.ResolvedReply;
import dev.fuzegate.domain.release.RunLabel;
import java.sql.SQLException;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The executor's release checks on the complete rendered buffer, immediately before release (Phase
 * 12). It reads the run's current label, the tenant's canaries and the fragments already seen, asks
 * the detectors the policy enables, runs {@link ReleaseChecks} and compares the resulting risk with
 * the risk the decision (and its approval) was given at: a higher risk now voids the release. A
 * canary records a tripwire here, before anything else happens; partial fragments are recorded so
 * later content is judged cumulatively. A store that cannot be read holds the release; nothing is
 * released on an unknown label, canary set or tripwire state.
 */
public final class ReleaseGate {

  private static final Logger LOG = LoggerFactory.getLogger(ReleaseGate.class);

  private final ReleaseStore store;
  private final Detectors.Policy detectorPolicy;
  private final Optional<Detectors.Port> detectors;
  private final Detectors.Verifier verifier;
  private final Clock clock;

  public ReleaseGate(
      ReleaseStore store,
      Detectors.Policy detectorPolicy,
      Optional<Detectors.Port> detectors,
      Detectors.Verifier verifier,
      Clock clock) {
    this.store = store;
    this.detectorPolicy = detectorPolicy;
    this.detectors = detectors;
    this.verifier = verifier;
    this.clock = clock;
  }

  public ReleaseStore store() {
    return store;
  }

  /** The outcome. */
  public sealed interface Result permits Clear, Refused {}

  /**
   * The buffer may be released.
   *
   * @param content its release-content digest
   * @param sensitive whether its bytes count as sensitive egress
   * @param signals accepted detector signals (recorded as heuristics)
   */
  public record Clear(Digest content, boolean sensitive, List<Detectors.Signal> signals)
      implements Result {}

  /**
   * Refused; nothing is released.
   *
   * @param reason reason
   * @param detail stable detail
   */
  public record Refused(ReleaseRefusal reason, String detail) implements Result {}

  /**
   * Checks one rendered reply.
   *
   * @param action the durable action
   * @param reply its fresh resolution
   * @param contract the stored contract
   * @param message the complete buffer
   * @param approvedRiskRevision the risk revision the decision recorded
   */
  public Result check(
      ResolvedAction action,
      ResolvedReply reply,
      TaskContract contract,
      ReplyRenderer.Rendered message,
      long approvedRiskRevision,
      MutableStateBinding approved) {
    RunLabel label;
    List<CanaryDetector.Canary> canaries;
    Map<String, Set<Integer>> seen;
    boolean tripped;
    try {
      label = store.label(action.identity().tenant(), action.identity().run());
      canaries = store.canaries(action.identity().tenant());
      seen = store.fragmentsSeen(action.identity().tenant());
      tripped = store.tripwireOpen(action.identity().run());
    } catch (SQLException | RuntimeException e) {
      return new Refused(ReleaseRefusal.LABEL_UNAVAILABLE, "RELEASE_STATE_UNAVAILABLE");
    }
    Digest content = message.digest(action.actionId(), reply.destination().id());
    Detectors.Outcome detected =
        Detectors.evaluate(
            detectorPolicy,
            detectors,
            verifier,
            new Detectors.Subject(Operation.CUSTOMER_REPLY, content, message.text()),
            clock.instant());
    ReleaseChecks.Verdict verdict =
        ReleaseChecks.evaluate(
            new ReleaseChecks.Inputs(
                new ReleasePolicy.Request(
                    reply.destination().destinationClass(),
                    reply.recipient(),
                    1,
                    label,
                    hasFreeText(reply),
                    reply.released(),
                    message.size(),
                    contract.destinations(),
                    false),
                message.text(),
                canaries,
                seen,
                tripped,
                detected));
    // A tripwire is recorded before anything else, whatever else fails afterwards.
    if (verdict instanceof ReleaseChecks.Refuse refuse && refuse.trip().isPresent()) {
      try {
        store.recordTripwire(
            action.identity().tenant(),
            action.identity().run(),
            action.task().taskId(),
            action.actionId(),
            refuse.trip().get());
      } catch (SQLException | RuntimeException e) {
        // The release is refused whatever happens; a lost tripwire is logged for the operator.
        LOG.error("release tripwire not recorded: action={}", action.actionId().value());
      }
    }
    boolean fragmentsRecorded;
    try {
      store.recordFragments(
          action.identity().tenant(),
          action.identity().run(),
          action.actionId(),
          verdict.partials());
      fragmentsRecorded = true;
    } catch (SQLException | RuntimeException e) {
      fragmentsRecorded = false;
    }
    return switch (verdict) {
      case ReleaseChecks.Refuse refuse -> new Refused(refuse.reason(), refuse.detail());
      case ReleaseChecks.Pass pass -> {
        try {
          if (!store.canaries(action.identity().tenant()).equals(canaries)
              || !store.label(action.identity().tenant(), action.identity().run()).equals(label)
              || store.tripwireOpen(action.identity().run())) {
            yield new Refused(ReleaseRefusal.LABEL_UNAVAILABLE, "RELEASE_STATE_CHANGED");
          }
        } catch (SQLException | RuntimeException e) {
          yield new Refused(ReleaseRefusal.LABEL_UNAVAILABLE, "RELEASE_STATE_UNAVAILABLE");
        }
        if (!approved.replyBinding().equals(Optional.of(reply.binding(label)))) {
          yield new Refused(ReleaseRefusal.APPROVAL_BINDING_CHANGED, "REPLY_BINDING_CHANGED");
        }
        if (!fragmentsRecorded) {
          // Partial fragments are a cumulative signal: content is not released unless its own
          // partial hits were recorded for the next release to be judged with.
          yield new Refused(ReleaseRefusal.LABEL_UNAVAILABLE, "FRAGMENTS_NOT_RECORDED");
        }
        long revision = ReleaseChecks.riskRevision(pass.risk());
        if (revision > approvedRiskRevision) {
          yield new Refused(ReleaseRefusal.RISK_RAISED_AFTER_APPROVAL, pass.risk().name());
        }
        boolean sensitive = reply.sensitive(label);
        yield new Clear(content, sensitive, detected.accepted());
      }
    };
  }

  /** Final fresh descriptor/label check, after detector and admission latency. */
  public Optional<Refused> currentBinding(
      ResolvedAction action,
      ResolvedReply reply,
      ReplyRenderer.Rendered message,
      MutableStateBinding approved,
      dev.fuzegate.contracts.model.TenantId tenant,
      dev.fuzegate.contracts.model.RunId run) {
    try {
      if (!approved.replyBinding().equals(Optional.of(reply.binding(store.label(tenant, run)))))
        return Optional.of(
            new Refused(ReleaseRefusal.APPROVAL_BINDING_CHANGED, "REPLY_BINDING_CHANGED"));
      if (store.tripwireOpen(run))
        return Optional.of(new Refused(ReleaseRefusal.TRIPWIRE_OPEN, "RELEASE_TRIPWIRE"));
      var findings = CanaryDetector.scan(message.text(), store.canaries(tenant));
      var trip = CanaryDetector.trip(findings, store.fragmentsSeen(tenant));
      if (trip.isPresent()) {
        store.recordTripwire(tenant, run, action.task().taskId(), action.actionId(), trip.get());
        return Optional.of(new Refused(ReleaseRefusal.CANARY_DETECTED, "CANARY_DETECTED"));
      }
      return Optional.empty();
    } catch (SQLException | RuntimeException e) {
      return Optional.of(
          new Refused(ReleaseRefusal.LABEL_UNAVAILABLE, "RELEASE_STATE_UNAVAILABLE"));
    }
  }

  private static boolean hasFreeText(ResolvedReply reply) {
    return switch (dev.fuzegate.domain.release.ReplyTemplates.bind(reply.arguments())) {
      case dev.fuzegate.domain.release.ReplyTemplates.BoundOk ok -> ok.bound().hasFreeText();
      case dev.fuzegate.domain.release.ReplyTemplates.Refused r -> true;
    };
  }
}
