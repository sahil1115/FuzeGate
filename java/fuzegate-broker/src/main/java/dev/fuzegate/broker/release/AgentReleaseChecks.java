package dev.fuzegate.broker.release;

import dev.fuzegate.broker.action.ActionStore;
import dev.fuzegate.broker.action.Settlement;
import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.broker.policy.Authorities;
import dev.fuzegate.broker.task.TaskAssignments;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.RefundResult;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.*;
import dev.fuzegate.contracts.read.SupportReadEnvelope;
import dev.fuzegate.domain.release.CanaryDetector;
import dev.fuzegate.domain.release.Detectors;
import dev.fuzegate.domain.release.ReleasePolicy;
import dev.fuzegate.domain.release.RunLabel;
import dev.fuzegate.domain.task.TaskReferenceResolver;
import dev.fuzegate.domain.task.TaskScope;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.decision.*;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Current, Java-owned admission for a buffered response to its assigned agent. The registered
 * support-system destination represents the task's authenticated support workflow; this never
 * authorizes external/model egress. Every return reads current task, assignment, run, authority,
 * company policy/obligations, kill lease, label, canaries and tripwire state. It never reserves or
 * dispatches an effect. Historical RELEASED is evidence of an earlier decision, not present
 * permission.
 */
public final class AgentReleaseChecks implements Settlement.ReleaseCheck {
  private static final Logger LOG = LoggerFactory.getLogger(AgentReleaseChecks.class);
  private final ActionStore store;
  private final JdbcTemplate jdbc;
  private final TaskAssignments tasks;
  private final Authorities authorities;
  private final PolicyDecisionPoint policy;
  private final ReleaseRecords records;
  private final Detectors.Policy detectorPolicy;
  private final Optional<Detectors.Port> detectors;
  private final Detectors.Verifier verifier;
  private final Clock clock;

  public AgentReleaseChecks(DataSource dataSource, PolicyDecisionPoint policy, Clock clock) {
    this(
        dataSource,
        policy,
        Detectors.Policy.NONE,
        Optional.empty(),
        (token, now) -> {
          throw new IllegalStateException("no detector signal key is trusted");
        },
        clock);
  }

  public AgentReleaseChecks(
      DataSource dataSource,
      PolicyDecisionPoint policy,
      Detectors.Policy detectorPolicy,
      Optional<Detectors.Port> detectors,
      Detectors.Verifier verifier,
      Clock clock) {
    this.store = new ActionStore(dataSource);
    this.jdbc = new JdbcTemplate(dataSource);
    this.tasks = new TaskAssignments(jdbc);
    this.authorities = new Authorities(jdbc);
    this.policy = policy;
    this.records = new ReleaseRecords(dataSource);
    this.detectorPolicy = detectorPolicy;
    this.detectors = detectors;
    this.verifier = verifier;
    this.clock = clock;
  }

  @Override
  public Optional<String> withhold(ActionId actionId, RefundResult result) {
    try {
      var action = store.resolvedAction(actionId).orElseThrow();
      var row = store.action(actionId).orElseThrow();
      var runRow = store.run(action.identity().run()).orElseThrow();
      var run =
          new AuthenticatedRun(
              action.identity().tenant(),
              action.identity().workload(),
              action.identity().run(),
              action.identity().initiatingPrincipal(),
              runRow.environment());
      var refund = (RefundCreateArguments) action.arguments();
      var customer =
          action.targets().stream()
              .filter(r -> r.kind() == ResourceKind.CUSTOMER)
              .map(ResourceRef::id)
              .findFirst();
      RunLabel served =
          new RunLabel(
              java.util.Set.of(DataClass.SUPPORT_CONTENT),
              customer.stream().collect(java.util.stream.Collectors.toSet()));
      records.raise(run.tenant(), run.run(), served, "ACTION_RESULT", actionId.value());
      return current(
          run,
          action.task(),
          row.generation().orElseThrow(),
          action.adapter(),
          action.operation(),
          new Target(ResourceKind.ORDER, refund.orderId(), customer, Optional.of(refund.amount())),
          actionId,
          result.toJson(),
          served);
    } catch (Exception e) {
      return Optional.of("RELEASE_STATE_UNAVAILABLE");
    }
  }

  public Optional<String> read(
      AuthenticatedRun run, SupportReadEnvelope envelope, JsonObject body, RunLabel served) {
    return current(
        run,
        envelope.task(),
        envelope.lifecycleGeneration(),
        CapabilityRegistry.SUPPORT_ADAPTER,
        Operation.SUPPORT_READ,
        new Target(
            envelope.resourceKind(), envelope.resourceId(), Optional.empty(), Optional.empty()),
        new ActionId("read-" + envelope.requestDigest().value().substring(7, 47)),
        body,
        served);
  }

  private Optional<String> current(
      AuthenticatedRun run,
      TaskBindingRef binding,
      long generation,
      AdapterId adapter,
      Operation operation,
      Target target,
      ActionId correlation,
      JsonObject body,
      RunLabel served) {
    try {
      var task = authorize(run, binding, generation, adapter, operation, target, correlation);
      // Read even for a structured result: unavailable label state must fail closed.
      RunLabel label = records.label(run.tenant(), run.run()).join(served);
      if (records.tripwireOpen(run.run())) return Optional.of("RELEASE_TRIPWIRE");
      String content = new String(CanonicalJson.bytes(body), StandardCharsets.UTF_8);
      var canaries = records.canaries(run.tenant());
      var findings = CanaryDetector.scan(content, canaries);
      var trip = CanaryDetector.trip(findings, records.fragmentsSeen(run.tenant()));
      if (trip.isPresent()) {
        records.recordTripwire(
            run.tenant(), run.run(), binding.taskId(), correlation, trip.get(), "AGENT_RELEASE");
        return Optional.of("CANARY_DETECTED");
      }
      records.recordFragments(
          run.tenant(),
          run.run(),
          correlation,
          findings.stream().filter(f -> !f.detection()).toList(),
          "AGENT_RELEASE");
      if (!task.contract()
          .destinations()
          .allowedDestinationClasses()
          .contains(DestinationClass.SUPPORT_SYSTEM)) {
        return Optional.of("DESTINATION_NOT_ALLOWED");
      }
      for (DataClass dataClass : label.dataClasses()) {
        if (dataClass == DataClass.PUBLIC || dataClass == DataClass.UNTRUSTED_CONTENT) continue;
        if (!ReleasePolicy.COMPANY
                .getOrDefault(dataClass, java.util.Set.of())
                .contains(DestinationClass.SUPPORT_SYSTEM)
            || task.contract().destinations().dataClassRules().stream()
                .noneMatch(
                    r ->
                        r.dataClass() == dataClass
                            && r.allowedDestinationClasses()
                                .contains(DestinationClass.SUPPORT_SYSTEM))) {
          return Optional.of("DATA_CLASS_NOT_RELEASABLE");
        }
      }
      for (ResourceId subject : label.subjects()) {
        if (!TaskScope.customers(task.contract()).contains(subject))
          return Optional.of("SUBJECT_NOT_IN_TASK");
      }
      var digest =
          Digests.of(
              DigestDomain.RELEASE_CONTENT,
              JsonObject.builder()
                  .put("action_id", correlation.value())
                  .put("destination_id", "assigned-agent-response")
                  .put("content", content)
                  .build());
      var detected =
          Detectors.evaluate(
              detectorPolicy,
              detectors,
              verifier,
              new Detectors.Subject(operation, digest, content),
              clock.instant());
      if (!detected.accepted().isEmpty())
        LOG.info(
            "agent response detector signals (heuristic): action={} signals={}",
            correlation.value(),
            detected.accepted().stream()
                .map(
                    s -> s.detector() + "@" + s.version() + ":" + s.reason() + ":" + s.confidence())
                .toList());
      if (detected.hold()) return Optional.of("CLASSIFIER_REQUIRED_UNAVAILABLE");
      if (detected.blocked() || detected.level() != Detectors.Level.NONE)
        return Optional.of("CLASSIFIER_REVIEW_REQUIRED");
      // Detectors can take time. Recheck current authority after them, never reuse the pre-read
      // or pre-detector verdict as permission for the final return.
      authorize(run, binding, generation, adapter, operation, target, correlation);
      if (records.tripwireOpen(run.run())) return Optional.of("RELEASE_TRIPWIRE");
      if (!records.label(run.tenant(), run.run()).join(served).equals(label)
          || !records.canaries(run.tenant()).equals(canaries))
        return Optional.of("RELEASE_STATE_UNAVAILABLE");
      var lateTrip = CanaryDetector.trip(findings, records.fragmentsSeen(run.tenant()));
      if (lateTrip.isPresent()) {
        records.recordTripwire(
            run.tenant(),
            run.run(),
            binding.taskId(),
            correlation,
            lateTrip.get(),
            "AGENT_RELEASE");
        return Optional.of("CANARY_DETECTED");
      }
      return Optional.empty();
    } catch (ReleaseDenied e) {
      return Optional.of(e.getMessage());
    } catch (Exception e) {
      return Optional.of("RELEASE_STATE_UNAVAILABLE");
    }
  }

  private TaskAssignments.CurrentTask authorize(
      AuthenticatedRun run,
      TaskBindingRef binding,
      long generation,
      AdapterId adapter,
      Operation operation,
      Target target,
      ActionId correlation)
      throws Exception {
    var runRow = store.run(run.run()).orElseThrow();
    var currentKill = store.liveKillGeneration(run.tenant());
    if (!runRow.active()
        || !runRow.tenant().equals(run.tenant())
        || !runRow.principal().equals(run.principal())
        || !runRow.workload().equals(run.workload())
        || runRow.environment() != run.environment()
        || currentKill.isEmpty()) throw new ReleaseDenied("RUN_NOT_CURRENT");
    if (!currentKillLease(run, currentKill.orElseThrow()))
      throw new ReleaseDenied("KILL_LEASE_EXPIRED");
    var task = tasks.current(run.tenant(), binding.taskId()).orElseThrow();
    var assigned =
        TaskReferenceResolver.resolve(
            Optional.of(binding.taskId()),
            run.context(),
            tasks.bindingsFor(run),
            id -> id.equals(binding.taskId()) ? Optional.of(task.snapshot()) : Optional.empty(),
            clock.instant());
    if (!(assigned instanceof TaskReferenceResolver.Resolved resolved)
        || !resolved.binding().equals(binding)
        || resolved.lifecycleGeneration() != generation)
      throw new ReleaseDenied("TASK_NOT_CURRENT");
    var decision =
        policy.decide(
            new PolicyRequest(
                run.context(),
                adapter,
                operation,
                target,
                new TaskState.Bound(binding, generation, task.snapshot(), task.contract()),
                authorities.load(run),
                List.of(),
                clock.instant()));
    if (decision.denied()
        || (operation == Operation.SUPPORT_READ && !decision.allowedWithoutObligations()))
      throw new ReleaseDenied(
          decision.reason().status() == 503
              ? "CURRENT_POLICY_UNAVAILABLE"
              : "CURRENT_POLICY_DENIED");
    if (!establishedResponseObligations(correlation, decision))
      throw new ReleaseDenied("CURRENT_RESPONSE_APPROVAL_CHANGED");
    return task;
  }

  private boolean currentKillLease(AuthenticatedRun run, long generation) {
    return Boolean.TRUE.equals(
        jdbc.queryForObject(
            "select fuzegate.kill_lease_current(?, ?)",
            Boolean.class,
            run.tenant().value(),
            generation));
  }

  /** Historical effect approval fulfills only the same established approval obligations. */
  private boolean establishedResponseObligations(ActionId correlation, PolicyDecision decision)
      throws java.sql.SQLException {
    if (decision.allowedWithoutObligations()) return true;
    if (decision.obligations().isEmpty()) return false;
    return store
        .latestDecision(correlation)
        .filter(prior -> prior.outcome() != DecisionOutcome.DENY)
        .filter(prior -> decision.policy().equals(Optional.of(prior.policy())))
        .filter(
            prior ->
                decision.obligations().stream()
                    .allMatch(
                        current ->
                            current.type() != ObligationType.DATA_RELEASE_REVIEW
                                && prior.obligations().stream()
                                    .anyMatch(
                                        established ->
                                            established.type() == current.type()
                                                && established.tier().compareTo(current.tier())
                                                    >= 0)))
        .isPresent();
  }

  private static final class ReleaseDenied extends RuntimeException {
    private static final long serialVersionUID = 1L;

    ReleaseDenied(String reason) {
      super(reason);
    }
  }
}
