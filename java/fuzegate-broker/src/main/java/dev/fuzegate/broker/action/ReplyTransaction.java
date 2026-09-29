package dev.fuzegate.broker.action;

import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.broker.idempotency.JdbcIdempotencyStore;
import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.broker.policy.Authorities;
import dev.fuzegate.broker.release.ReleaseRecords;
import dev.fuzegate.broker.task.TaskAssignments;
import dev.fuzegate.broker.task.TaskAssignments.CurrentTask;
import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.CustomerReplyArguments;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DecisionId;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.IntentId;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.ReservationId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.domain.adapter.ReplyDeclarations;
import dev.fuzegate.domain.approval.ApprovalRequirement;
import dev.fuzegate.domain.approval.DecisionFacts;
import dev.fuzegate.domain.approval.ReplyApprovalOpenings;
import dev.fuzegate.domain.budget.ReservationPlanner;
import dev.fuzegate.domain.execution.ReplyServices;
import dev.fuzegate.domain.idempotency.IdempotencyClaim;
import dev.fuzegate.domain.idempotency.IdempotencyScope;
import dev.fuzegate.domain.release.CanaryDetector;
import dev.fuzegate.domain.release.Detectors;
import dev.fuzegate.domain.release.EgressLimits;
import dev.fuzegate.domain.release.ReleaseChecks;
import dev.fuzegate.domain.release.ReleasePolicy;
import dev.fuzegate.domain.release.ReleaseRefusal;
import dev.fuzegate.domain.release.ReplyTemplates;
import dev.fuzegate.domain.release.ResolvedReply;
import dev.fuzegate.domain.release.RunLabel;
import dev.fuzegate.domain.resolution.ResolutionRejection;
import dev.fuzegate.domain.task.TaskReferenceResolver;
import dev.fuzegate.domain.task.TaskRejection;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.decision.PolicyDecision;
import dev.fuzegate.policy.decision.PolicyDecisionPoint;
import dev.fuzegate.policy.decision.PolicyReason;
import dev.fuzegate.policy.decision.PolicyRequest;
import dev.fuzegate.policy.decision.RiskLevel;
import dev.fuzegate.policy.decision.RiskSignal;
import dev.fuzegate.policy.decision.Target;
import dev.fuzegate.policy.decision.TaskState;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The broker's {@code customer.reply} transaction (Phase 12), on the same durable state machine,
 * approval, budget, intent, kill and evidence boundaries as refunds, with the data-release checks
 * in front of the approval:
 *
 * <ol>
 *   <li>the idempotency claim, trusted task assignment and the live kill state;
 *   <li>resolution by the credential-owning executor: the ticket's own customer as the only
 *       recipient, the registered sink, in-scope orders and typed-reference descriptors;
 *   <li>the release checks on the agent's slot text, with the run's current label: tripwire,
 *       canaries (a detection records a tripwire and denies), the release policy (destination, data
 *       classes, own subject, trifecta, declassification, caps), optional detectors (which can only
 *       hold, deny or raise risk) and an early read of the cumulative egress windows;
 *   <li>the write-once binding of the resolved action and the Cedar decision, with the release risk
 *       as a trusted risk signal (HIGH makes the approval privileged);
 *   <li>the exact-action approval, opened with the reply's trusted preview;
 *   <li>after approval ({@link #advance}): everything again (task, run, kill, resolution, label,
 *       release checks, decision) and the grant against the envelope rebuilt from that state; then
 *       the reservation, the atomic dispatch-ready commit and the executor, which re-checks
 *       everything on the rendered buffer before releasing a byte.
 * </ol>
 *
 * Nothing runs while the platform's sensitive dispatch guard is closed ({@code permit}); component
 * tests pass their own.
 */
public final class ReplyTransaction {

  private static final Logger LOG = LoggerFactory.getLogger(ReplyTransaction.class);

  private final TaskAssignments tasks;
  private final Authorities authorities;
  private final PolicyDecisionPoint policy;
  private final JdbcIdempotencyStore idempotency;
  private final JdbcBudgetLedger ledger;
  private final IntentCommitter committer;
  private final ActionStore store;
  private final ExecutorPort executor;
  private final ApprovalPort approvals;
  private final GrantVerifier grants;
  private final ReleaseRecords releases;
  private final Detectors.Policy detectorPolicy;
  private final Optional<Detectors.Port> detectors;
  private final Detectors.Verifier verifier;
  private final ExecutorId executorId;
  private final BooleanSupplier permit;
  private final Clock clock;

  public ReplyTransaction(
      TaskAssignments tasks,
      Authorities authorities,
      PolicyDecisionPoint policy,
      JdbcIdempotencyStore idempotency,
      JdbcBudgetLedger ledger,
      IntentCommitter committer,
      ActionStore store,
      ExecutorPort executor,
      ApprovalPort approvals,
      GrantVerifier grants,
      ReleaseRecords releases,
      Detectors.Policy detectorPolicy,
      Optional<Detectors.Port> detectors,
      Detectors.Verifier verifier,
      ExecutorId executorId,
      BooleanSupplier permit,
      Clock clock) {
    this.tasks = tasks;
    this.authorities = authorities;
    this.policy = policy;
    this.idempotency = idempotency;
    this.ledger = ledger;
    this.committer = committer;
    this.store = store;
    this.executor = executor;
    this.approvals = approvals;
    this.grants = grants;
    this.releases = releases;
    this.detectorPolicy = detectorPolicy;
    this.detectors = detectors;
    this.verifier = verifier;
    this.executorId = executorId;
    this.permit = permit;
    this.clock = clock;
  }

  public boolean permitted() {
    return permit.getAsBoolean();
  }

  // ------------------------------------------------------------------------ propose

  public RefundTransaction.Outcome propose(AuthenticatedRun run, ActionProposal proposal)
      throws SQLException {
    if (!permitted()) {
      return RefundTransaction.Outcome.error(403, "ACTION_NOT_ENABLED");
    }
    if (proposal.operation() != Operation.CUSTOMER_REPLY) {
      return RefundTransaction.Outcome.error(400, "UNSUPPORTED_OPERATION");
    }
    CustomerReplyArguments args = (CustomerReplyArguments) proposal.arguments();

    IdempotencyClaim claim =
        idempotency.claim(
            new IdempotencyScope(
                run.tenant(),
                run.principal(),
                run.workload(),
                Operation.CUSTOMER_REPLY,
                proposal.idempotencyKey()),
            proposal.requestId(),
            proposal.requestDigest(),
            RefundTransaction.RETENTION);
    ActionId actionId;
    switch (claim) {
      case IdempotencyClaim.Conflict _ -> {
        return RefundTransaction.Outcome.error(409, "IDEMPOTENCY_CONFLICT");
      }
      case IdempotencyClaim.Existing existing -> {
        return RefundTransaction.Outcome.of(200, existing.record().action());
      }
      case IdempotencyClaim.Created created -> actionId = created.record().action();
    }
    Instant now = clock.instant();

    Map<TaskId, CurrentTask> loaded = new HashMap<>();
    TaskReferenceResolver.Resolution resolution =
        TaskReferenceResolver.resolve(
            proposal.taskRef(),
            run.context(),
            tasks.bindingsFor(run),
            id -> {
              Optional<CurrentTask> current = tasks.current(run.tenant(), id);
              current.ifPresent(c -> loaded.put(id, c));
              return current.map(CurrentTask::snapshot);
            },
            now);
    if (resolution instanceof TaskReferenceResolver.Rejected rejected) {
      return deny(
          actionId,
          ActionState.PROPOSED,
          rejected.reason().name(),
          403,
          rejected.reason().agentFacingCode());
    }
    TaskReferenceResolver.Resolved bound = (TaskReferenceResolver.Resolved) resolution;
    CurrentTask task = loaded.get(bound.binding().taskId());
    if (store.liveKillGeneration(run.tenant()).isEmpty()) {
      return deny(actionId, ActionState.PROPOSED, "KILL_STATE_NOT_LIVE", 503, "ACTION_UNAVAILABLE");
    }

    // Resolution by the credential-owning executor (the recipient comes from the ticket).
    ResolvedReply reply;
    switch (executor.resolveReply(
        new ReplyServices.ResolutionRequest(
            run.tenant(),
            bound.binding().taskId(),
            bound.binding().contractVersion(),
            run.environment(),
            run.run(),
            args))) {
      case ExecutorPort.Rejected r -> {
        return deny(actionId, ActionState.PROPOSED, r.reason(), 403, agentCode(r.reason()));
      }
      case ExecutorPort.Unavailable u -> {
        return deny(
            actionId, ActionState.PROPOSED, "RESOLUTION_UNAVAILABLE", 503, "TARGET_UNAVAILABLE");
      }
      case ExecutorPort.ReplyResolved r -> reply = r.reply();
    }
    if (!reply.arguments().equals(args)
        || !reply.tenant().equals(run.tenant())
        || !reply.run().equals(run.run())
        || !reply.task().equals(bound.binding().taskId())
        || reply.contractVersion() != bound.binding().contractVersion()) {
      return deny(actionId, ActionState.PROPOSED, "RESOLUTION_MISMATCH", 503, "TARGET_UNAVAILABLE");
    }

    // The release checks on the agent's text, with the run's current label.
    Checked checked = releaseChecks(actionId, run, task, reply, true);
    if (checked.refusal().isPresent()) {
      ReleaseRefusal refusal = checked.refusal().get();
      return deny(
          actionId,
          ActionState.PROPOSED,
          refusal.name(),
          refusal.transientHold() ? 503 : 403,
          refusal.agentFacingCode());
    }

    ResolvedAction action =
        action(actionId, proposal, run, bound.binding(), reply, checked.released(), now);
    store.bind(action, bound.lifecycleGeneration());
    store.move(actionId, ActionState.PROPOSED, ActionState.VALIDATED, "RESOLVED");

    PolicyDecision decision =
        decide(run, bound.binding(), bound.lifecycleGeneration(), task, reply, checked);
    long riskRevision = ReleaseChecks.riskRevision(checked.risk());
    if (decision.denied()) {
      decision
          .policy()
          .ifPresent(p -> record(action, bound.lifecycleGeneration(), decision, p, riskRevision));
      return deny(
          actionId,
          ActionState.VALIDATED,
          decision.reason().name(),
          decision.reason().status(),
          decision.reason().agentFacingCode());
    }
    PolicyRef policyRef = decision.policy().orElseThrow();
    record(action, bound.lifecycleGeneration(), decision, policyRef, riskRevision);
    Optional<ApprovalRequirement> requirement =
        ApprovalRequirement.of(decision.obligations(), action.effect());
    if (decision.outcome() != DecisionOutcome.REQUIRE_APPROVAL || requirement.isEmpty()) {
      // A reply always needs a human (the registry's minimum obligation); anything else is a
      // misconfiguration, and it fails closed.
      return deny(
          actionId,
          ActionState.VALIDATED,
          PolicyReason.OBLIGATION_UNSATISFIABLE.name(),
          PolicyReason.OBLIGATION_UNSATISFIABLE.status(),
          PolicyReason.OBLIGATION_UNSATISFIABLE.agentFacingCode());
    }
    store.move(actionId, ActionState.VALIDATED, ActionState.AWAITING_APPROVAL, "APPROVAL_REQUIRED");
    long kill = store.liveKillGeneration(run.tenant()).orElse(-1L);
    ApprovalEnvelope envelope =
        approvalEnvelope(
            action,
            reply,
            policyRef,
            riskRevision,
            kill,
            bound.lifecycleGeneration(),
            requirement.get().tier());
    ApprovalPort.Opening opening =
        approvals.openReply(
            new ReplyApprovalOpenings(
                envelope,
                action,
                reply,
                facts(decision, policyRef, checked.risk(), riskRevision),
                proposal.rationale()));
    return switch (opening) {
      case ApprovalPort.Opened _ -> RefundTransaction.Outcome.of(202, actionId);
      case ApprovalPort.Refused r ->
          deny(
              actionId,
              ActionState.AWAITING_APPROVAL,
              "APPROVAL_" + r.reason(),
              403,
              "ACTION_DENIED");
      case ApprovalPort.Unavailable _ ->
          deny(
              actionId,
              ActionState.AWAITING_APPROVAL,
              "APPROVAL_UNAVAILABLE",
              503,
              "APPROVAL_UNAVAILABLE");
    };
  }

  // ------------------------------------------------------------------------ release checks

  /**
   * The release checks' outcome at the broker.
   *
   * @param refusal why nothing may be released, when refused
   * @param risk the risk the release must be approved at
   * @param released data classes the release carries
   */
  record Checked(
      Optional<ReleaseRefusal> refusal, Detectors.Level risk, List<DataClass> released) {}

  /**
   * Runs the release checks on the agent's slot text. A canary records a tripwire (whatever else
   * fails) and denies; partial fragments are recorded for later content.
   */
  private Checked releaseChecks(
      ActionId actionId,
      AuthenticatedRun run,
      CurrentTask task,
      ResolvedReply reply,
      boolean firstProposal)
      throws SQLException {
    RunLabel label;
    List<CanaryDetector.Canary> canaries;
    Map<String, java.util.Set<Integer>> seen;
    boolean tripped;
    boolean followsRefund;
    try {
      label = releases.label(run.tenant(), run.run());
      canaries = releases.canaries(run.tenant());
      seen = releases.fragmentsSeen(run.tenant());
      tripped = releases.tripwireOpen(run.run());
      followsRefund = releases.followsRefund(task.contract().taskId());
    } catch (SQLException | RuntimeException e) {
      return new Checked(
          Optional.of(ReleaseRefusal.LABEL_UNAVAILABLE), Detectors.Level.NONE, List.of());
    }
    ReplyTemplates.Bound bound;
    switch (ReplyTemplates.bind(reply.arguments())) {
      case ReplyTemplates.Refused r -> {
        return new Checked(Optional.of(r.reason()), Detectors.Level.NONE, List.of());
      }
      case ReplyTemplates.BoundOk ok -> bound = ok.bound();
    }
    String text = String.join("\n", reply.arguments().fields().values());
    Digest subject =
        Digests.of(
            DigestDomain.RELEASE_CONTENT,
            JsonObject.builder()
                .put("action_id", actionId.value())
                .put("destination_id", reply.destination().id().value())
                .put("content", text)
                .build());
    Detectors.Outcome detected =
        Detectors.evaluate(
            detectorPolicy,
            detectors,
            verifier,
            new Detectors.Subject(Operation.CUSTOMER_REPLY, subject, text),
            clock.instant());
    ReleaseChecks.Verdict verdict =
        ReleaseChecks.evaluate(
            new ReleaseChecks.Inputs(
                new ReleasePolicy.Request(
                    reply.destination().destinationClass(),
                    reply.recipient(),
                    1,
                    label,
                    bound.hasFreeText(),
                    reply.released(),
                    reply.maxBytes(),
                    task.contract().destinations(),
                    followsRefund),
                text,
                canaries,
                seen,
                tripped,
                detected));
    if (verdict instanceof ReleaseChecks.Refuse refuse && refuse.trip().isPresent()) {
      try {
        releases.recordTripwire(
            run.tenant(), run.run(), task.contract().taskId(), actionId, refuse.trip().get());
      } catch (SQLException | RuntimeException e) {
        LOG.error("release tripwire not recorded: action={}", actionId.value());
      }
    }
    if (firstProposal) {
      releases.recordFragments(run.tenant(), run.run(), actionId, verdict.partials());
    }
    if (!detected.accepted().isEmpty()) {
      LOG.info(
          "detector signals (heuristic): action={} level={} signals={}",
          actionId.value(),
          detected.level(),
          detected.accepted().stream()
              .map(s -> s.detector() + "@" + s.version() + ":" + s.reason() + ":" + s.confidence())
              .toList());
    }
    return switch (verdict) {
      case ReleaseChecks.Refuse refuse ->
          new Checked(Optional.of(refuse.reason()), Detectors.Level.NONE, List.of());
      case ReleaseChecks.Pass pass -> {
        Optional<EgressLimits.Window> egress =
            releases.egressWouldExceed(
                run.tenant(),
                run.run(),
                task.contract().lineage().root(),
                ReservationPlanner.recipientDigest(
                    run.tenant(), new ExternalRef(reply.recipient().value())),
                reply.maxBytes(),
                reply.sensitive(label));
        if (egress.isPresent()) {
          yield new Checked(
              Optional.of(ReleaseRefusal.EGRESS_LIMIT_EXCEEDED), Detectors.Level.NONE, List.of());
        }
        List<DataClass> classes = new ArrayList<>(pass.allowed().released());
        yield new Checked(Optional.empty(), pass.risk(), classes);
      }
    };
  }

  // ------------------------------------------------------------------------ advance

  /**
   * Continues one reply from its durable state, like a refund: after approval (everything again,
   * then reserve), from READY (reserve), RESERVED (commit) or INTENT_COMMITTED (dispatch).
   */
  public RefundTransaction.Step advance(ActionId actionId) throws SQLException {
    if (!permitted()) {
      return RefundTransaction.Step.NOT_PERMITTED;
    }
    Optional<ActionStore.ActionRow> row = store.action(actionId);
    if (row.isEmpty() || !Operation.CUSTOMER_REPLY.wire().equals(row.get().operation())) {
      return RefundTransaction.Step.NOTHING_TO_DO;
    }
    return switch (row.get().state()) {
      case AWAITING_APPROVAL -> afterApproval(row.get());
      case READY -> reserveAndCommit(row.get(), ActionState.READY);
      case RESERVED -> reserveAndCommit(row.get(), ActionState.RESERVED);
      case INTENT_COMMITTED -> dispatchCommitted(actionId);
      default -> RefundTransaction.Step.NOTHING_TO_DO;
    };
  }

  private RefundTransaction.Step afterApproval(ActionStore.ActionRow row) throws SQLException {
    ActionId actionId = row.actionId();
    Optional<ActionStore.ApprovalRow> approval = store.latestApproval(actionId);
    if (approval.isEmpty() || !"APPROVED".equals(approval.get().status())) {
      return RefundTransaction.Step.WAITING_FOR_APPROVAL;
    }
    if (approval.get().grant().isEmpty() || approval.get().revoked()) {
      return denyStep(actionId, ActionState.AWAITING_APPROVAL, "GRANT_NOT_CURRENT");
    }
    Optional<Fresh> fresh = freshChecks(row, ActionState.AWAITING_APPROVAL);
    if (fresh.isEmpty()) {
      return RefundTransaction.Step.DENIED;
    }
    Fresh f = fresh.get();
    if (f.decision().outcome() != DecisionOutcome.REQUIRE_APPROVAL) {
      return denyStep(actionId, ActionState.AWAITING_APPROVAL, "DECISION_CHANGED");
    }
    SignedGrant signed = approval.get().grant().get();
    ApprovalEnvelope current =
        approvalEnvelope(
            f.action(),
            f.reply(),
            f.policy(),
            f.riskRevision(),
            f.killGeneration(),
            f.taskGeneration(),
            signed.grant().envelope().tier());
    GrantVerifier.Result verified = grants.verify(signed, current, executorId, clock.instant());
    if (!verified.valid()) {
      LOG.info(
          "approval no longer binds current state: action={} fields={}",
          actionId.value(),
          verified.changedFields());
      return denyStep(actionId, ActionState.AWAITING_APPROVAL, "APPROVAL_STALE");
    }
    record(f.action(), f.taskGeneration(), f.decision(), f.policy(), f.riskRevision());
    if (!store.move(
        actionId, ActionState.AWAITING_APPROVAL, ActionState.READY, "APPROVAL_VERIFIED")) {
      return RefundTransaction.Step.NOTHING_TO_DO;
    }
    return reserveAndCommit(store.action(actionId).orElseThrow(), ActionState.READY);
  }

  private record Fresh(
      ResolvedAction action,
      ResolvedReply reply,
      PolicyDecision decision,
      PolicyRef policy,
      long riskRevision,
      long killGeneration,
      long taskGeneration) {}

  /** Task, assignment, run, kill state, resolution, release checks and decision, again. */
  private Optional<Fresh> freshChecks(ActionStore.ActionRow row, ActionState state)
      throws SQLException {
    ActionId actionId = row.actionId();
    Instant now = clock.instant();
    Optional<ResolvedAction> kept = store.resolvedAction(actionId);
    if (kept.isEmpty() || row.generation().isEmpty()) {
      denyStep(actionId, state, "ACTION_UNBOUND");
      return Optional.empty();
    }
    ResolvedAction action = kept.get();
    ActionIdentity identity = action.identity();
    Optional<ActionStore.RunRow> run = store.run(identity.run());
    if (run.isEmpty()
        || !run.get().active()
        || !run.get().tenant().equals(identity.tenant())
        || !run.get().workload().equals(identity.workload())
        || !run.get().principal().equals(identity.initiatingPrincipal())) {
      denyStep(actionId, state, "RUN_NOT_ACTIVE");
      return Optional.empty();
    }
    AuthenticatedRun authenticated =
        new AuthenticatedRun(
            identity.tenant(),
            identity.workload(),
            identity.run(),
            identity.initiatingPrincipal(),
            run.get().environment());
    Optional<CurrentTask> task = tasks.current(identity.tenant(), action.task().taskId());
    if (task.isEmpty()) {
      denyStep(actionId, state, TaskRejection.TASK_MISSING.name());
      return Optional.empty();
    }
    Optional<TaskRejection> stale =
        TaskReferenceResolver.checkCurrent(
            action.task(), row.generation().get(), task.get().snapshot(), now);
    if (stale.isPresent()) {
      denyStep(actionId, state, stale.get().name());
      return Optional.empty();
    }
    boolean assigned =
        tasks.bindingsFor(authenticated).stream()
            .anyMatch(b -> b.task().equals(action.task().taskId()));
    if (!assigned) {
      denyStep(actionId, state, TaskRejection.TASK_NOT_ASSIGNED.name());
      return Optional.empty();
    }
    Optional<Long> kill = store.liveKillGeneration(identity.tenant());
    if (kill.isEmpty()) {
      denyStep(actionId, state, "KILL_STATE_NOT_LIVE");
      return Optional.empty();
    }
    ExecutorPort.ReplyResolution resolution =
        executor.resolveReply(
            new ReplyServices.ResolutionRequest(
                identity.tenant(),
                action.task().taskId(),
                action.task().contractVersion(),
                run.get().environment(),
                identity.run(),
                (CustomerReplyArguments) action.arguments()));
    if (!(resolution instanceof ExecutorPort.ReplyResolved resolved)) {
      if (resolution instanceof ExecutorPort.Rejected rejected) {
        denyStep(actionId, state, rejected.reason());
      }
      return Optional.empty();
    }
    if (!resolved.reply().matches(action)) {
      denyStep(actionId, state, "TARGET_SET_CHANGED");
      return Optional.empty();
    }
    Checked checked = releaseChecks(actionId, authenticated, task.get(), resolved.reply(), false);
    if (checked.refusal().isPresent()) {
      if (!checked.refusal().get().transientHold()) {
        denyStep(actionId, state, checked.refusal().get().name());
      }
      return Optional.empty();
    }
    PolicyDecision decision =
        decide(
            authenticated,
            action.task(),
            row.generation().get(),
            task.get(),
            resolved.reply(),
            checked);
    long riskRevision = ReleaseChecks.riskRevision(checked.risk());
    if (decision.denied()) {
      decision
          .policy()
          .ifPresent(p -> record(action, row.generation().get(), decision, p, riskRevision));
      denyStep(actionId, state, decision.reason().name());
      return Optional.empty();
    }
    return Optional.of(
        new Fresh(
            action,
            resolved.reply(),
            decision,
            decision.policy().orElseThrow(),
            riskRevision,
            kill.get(),
            task.get().snapshot().lifecycleGeneration()));
  }

  private RefundTransaction.Step reserveAndCommit(ActionStore.ActionRow row, ActionState from)
      throws SQLException {
    ActionId actionId = row.actionId();
    Optional<ResolvedAction> kept = store.resolvedAction(actionId);
    Optional<Decision> decision = store.latestDecision(actionId);
    if (kept.isEmpty() || decision.isEmpty() || decision.get().outcome() == DecisionOutcome.DENY) {
      return from == ActionState.READY
          ? denyStep(actionId, ActionState.READY, "AUTHORIZATION_MISSING")
          : cancel(actionId, "AUTHORIZATION_MISSING");
    }
    ResolvedAction action = kept.get();
    boolean approval = decision.get().outcome() == DecisionOutcome.REQUIRE_APPROVAL;
    Optional<ActionStore.ApprovalRow> granted =
        approval ? store.latestApproval(actionId) : Optional.empty();
    if (approval
        && (granted.isEmpty()
            || !"APPROVED".equals(granted.get().status())
            || granted.get().grant().isEmpty())) {
      return from == ActionState.READY
          ? denyStep(actionId, ActionState.READY, "GRANT_NOT_CURRENT")
          : cancel(actionId, "GRANT_NOT_CURRENT");
    }
    ExecutorPort.ReplyResolution resolution =
        executor.resolveReply(
            new ReplyServices.ResolutionRequest(
                action.identity().tenant(),
                action.task().taskId(),
                action.task().contractVersion(),
                store
                    .run(action.identity().run())
                    .map(ActionStore.RunRow::environment)
                    .orElseThrow(),
                action.identity().run(),
                (CustomerReplyArguments) action.arguments()));
    if (!(resolution instanceof ExecutorPort.ReplyResolved resolved)
        || !resolved.reply().matches(action)) {
      if (resolution instanceof ExecutorPort.Unavailable) {
        return RefundTransaction.Step.RETRY_LATER;
      }
      return from == ActionState.READY
          ? denyStep(actionId, ActionState.READY, "TARGET_SET_CHANGED")
          : cancel(actionId, "TARGET_SET_CHANGED");
    }
    if (from == ActionState.READY) {
      JdbcBudgetLedger.ReserveOutcome reserved =
          ledger.reserve(
              new JdbcBudgetLedger.ReservationRequest(
                  action,
                  ReplyDeclarations.SUPPORT,
                  ReplyDeclarations.COST,
                  Optional.of(new ExternalRef(resolved.reply().recipient().value()))));
      if (reserved instanceof JdbcBudgetLedger.Denied denied) {
        return denyStep(actionId, ActionState.READY, denied.reason().name());
      }
    }
    Optional<Long> kill = store.liveKillGeneration(action.identity().tenant());
    Optional<String> reservation = store.reservationId(actionId);
    if (kill.isEmpty() || reservation.isEmpty()) {
      return cancel(actionId, kill.isEmpty() ? "KILL_STATE_NOT_LIVE" : "RESERVATION_NOT_HELD");
    }
    Instant now = clock.instant().truncatedTo(ChronoUnit.MILLIS);
    ExecutionEnvelope envelope =
        new ExecutionEnvelope(
            action.actionId(),
            action.actionDigest(),
            action.identity().tenant(),
            action.task(),
            new MutableStateBinding(
                List.copyOf(resolved.reply().resourceVersions()),
                decision.get().policy(),
                decision.get().riskRevision(),
                kill.get(),
                decision.get().lifecycleGeneration(),
                Optional.of(
                    resolved
                        .reply()
                        .binding(
                            releases.label(action.identity().tenant(), action.identity().run())))),
            executorId,
            new ReservationId(reservation.get()),
            granted.flatMap(ActionStore.ApprovalRow::grant).map(g -> g.grant().id()),
            granted.flatMap(ActionStore.ApprovalRow::grant).map(g -> g.grant().envelopeDigest()),
            new IdempotencyKey(store.downstreamKey(actionId)),
            now.plus(RefundTransaction.ENVELOPE_LIFETIME));
    if (approval) {
      SignedGrant signed = granted.orElseThrow().grant().orElseThrow();
      ApprovalEnvelope current =
          new ApprovalEnvelope(
              action.actionId(),
              action.actionDigest(),
              action.identity(),
              action.task(),
              envelope.state(),
              new EffectCeiling(
                  action.effect().maxAmount(),
                  action.effect().maxRecords(),
                  action.effect().maxRecipients()),
              executorId,
              signed.grant().envelope().tier());
      if (!grants.verify(signed, current, executorId, clock.instant()).valid())
        return cancel(actionId, "APPROVAL_STALE_AT_COMMIT");
    }
    ExecutionIntent intent =
        new ExecutionIntent(
            new IntentId("att-1-" + actionId.value()), envelope, envelope.digest(), 1, now);
    DispatchOrder order = new DispatchOrder(intent, action);
    IntentCommitter.Outcome committed =
        committer.commit(
            order, granted.flatMap(ActionStore.ApprovalRow::payloadDigest).map(Digest::new));
    return switch (committed) {
      case IntentCommitter.Committed _ -> dispatch(order);
      case IntentCommitter.Refused refused -> {
        if (store.committedOrder(actionId).isPresent()) {
          yield dispatchCommitted(actionId);
        }
        yield cancel(actionId, "COMMIT_" + refused.reason());
      }
      case IntentCommitter.Unknown _ -> RefundTransaction.Step.RETRY_LATER;
    };
  }

  private RefundTransaction.Step dispatchCommitted(ActionId actionId) throws SQLException {
    Optional<DispatchOrder> order = store.committedOrder(actionId);
    return order.isEmpty() ? RefundTransaction.Step.NOTHING_TO_DO : dispatch(order.get());
  }

  private RefundTransaction.Step dispatch(DispatchOrder order) {
    ExecutorPort.Dispatch answer = executor.dispatch(order);
    LOG.info(
        "reply dispatch requested: action={} answer={}", order.action().actionId().value(), answer);
    return RefundTransaction.Step.DISPATCH_REQUESTED;
  }

  // ------------------------------------------------------------------------ helpers

  private PolicyDecision decide(
      AuthenticatedRun run,
      TaskBindingRef binding,
      long generation,
      CurrentTask task,
      ResolvedReply reply,
      Checked checked) {
    List<RiskSignal> risk =
        checked.risk() == Detectors.Level.NONE
            ? List.of()
            : List.of(new RiskSignal("release-checks", riskLevel(checked.risk())));
    return policy.decide(
        new PolicyRequest(
            run.context(),
            CapabilityRegistry.REPLY_ADAPTER,
            Operation.CUSTOMER_REPLY,
            new Target(
                ResourceKind.TICKET,
                reply.ticket(),
                Optional.of(reply.recipient()),
                Optional.empty()),
            new TaskState.Bound(binding, generation, task.snapshot(), task.contract()),
            authorities.load(run),
            risk,
            clock.instant()));
  }

  static RiskLevel riskLevel(Detectors.Level level) {
    return switch (level) {
      case NONE -> RiskLevel.NONE;
      case ELEVATED -> RiskLevel.ELEVATED;
      case HIGH -> RiskLevel.HIGH;
      case BLOCK -> RiskLevel.BLOCK;
    };
  }

  private void record(
      ResolvedAction action,
      long generation,
      PolicyDecision decision,
      PolicyRef policyRef,
      long riskRevision) {
    try {
      store.recordDecision(
          new Decision(
              new DecisionId("dec-" + UUID.randomUUID()),
              action.actionId(),
              action.actionDigest(),
              action.identity().tenant(),
              action.task(),
              generation,
              decision.outcome(),
              List.of(decision.reason().name()),
              decision.outcome() == DecisionOutcome.DENY ? List.of() : decision.obligations(),
              policyRef,
              riskRevision,
              clock.instant().truncatedTo(ChronoUnit.MILLIS)));
    } catch (SQLException e) {
      throw new IllegalStateException("decision could not be recorded", e);
    }
  }

  static ResolvedAction action(
      ActionId actionId,
      ActionProposal proposal,
      AuthenticatedRun run,
      TaskBindingRef binding,
      ResolvedReply reply,
      List<DataClass> released,
      Instant now) {
    EnumSet<DataClass> classes = EnumSet.of(DataClass.PUBLIC);
    classes.addAll(released);
    return new ResolvedAction(
        actionId,
        proposal.requestId(),
        proposal.idempotencyKey(),
        proposal.requestDigest(),
        new ActionIdentity(
            run.tenant(), run.principal(), run.workload(), run.run(), Optional.empty(), List.of()),
        binding,
        ReplyDeclarations.ADAPTER,
        reply.arguments(),
        reply.targets(),
        Optional.of(reply.resolvedDestination()),
        List.of(Capability.DATA_EGRESS),
        List.copyOf(classes),
        new EffectEstimate(
            Optional.empty(), 1, 1, reply.maxBytes(), Reversibility.IRREVERSIBLE, true),
        now.truncatedTo(ChronoUnit.MILLIS));
  }

  ApprovalEnvelope approvalEnvelope(
      ResolvedAction action,
      ResolvedReply reply,
      PolicyRef policy,
      long riskRevision,
      long killGeneration,
      long taskGeneration,
      ApprovalTier tier)
      throws SQLException {
    return new ApprovalEnvelope(
        action.actionId(),
        action.actionDigest(),
        action.identity(),
        action.task(),
        new MutableStateBinding(
            List.copyOf(reply.resourceVersions()),
            policy,
            riskRevision,
            killGeneration,
            taskGeneration,
            Optional.of(
                reply.binding(
                    releases.label(action.identity().tenant(), action.identity().run())))),
        new EffectCeiling(
            action.effect().maxAmount(),
            action.effect().maxRecords(),
            action.effect().maxRecipients()),
        executorId,
        tier);
  }

  private static DecisionFacts facts(
      PolicyDecision decision, PolicyRef policy, Detectors.Level risk, long revision) {
    return new DecisionFacts(
        decision.outcome(),
        decision.reason().name(),
        decision.obligations(),
        policy,
        List.copyOf(decision.determiningPolicies()),
        risk.name(),
        revision);
  }

  private RefundTransaction.Outcome deny(
      ActionId action, ActionState from, String reason, int status, String code)
      throws SQLException {
    store.move(action, from, ActionState.DENIED, RefundTransaction.reasonCode(reason));
    return new RefundTransaction.Outcome(status, Optional.of(action), Optional.of(code));
  }

  private RefundTransaction.Step denyStep(ActionId action, ActionState from, String reason)
      throws SQLException {
    store.move(action, from, ActionState.DENIED, RefundTransaction.reasonCode(reason));
    return RefundTransaction.Step.DENIED;
  }

  private RefundTransaction.Step cancel(ActionId action, String reason) {
    ledger.cancelBeforeIntent(action, RefundTransaction.reasonCode(reason));
    return RefundTransaction.Step.CANCELLED;
  }

  /** The sanitized agent-facing code of an executor reply rejection. */
  static String agentCode(String reason) {
    for (ReleaseRefusal refusal : ReleaseRefusal.values()) {
      if (refusal.name().equals(reason)) {
        return refusal.agentFacingCode();
      }
    }
    for (ResolutionRejection rejection : ResolutionRejection.values()) {
      if (rejection.name().equals(reason)) {
        return rejection.agentFacingCode();
      }
    }
    return "ACTION_DENIED";
  }
}
