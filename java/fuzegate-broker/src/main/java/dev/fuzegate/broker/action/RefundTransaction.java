package dev.fuzegate.broker.action;

import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.broker.idempotency.JdbcIdempotencyStore;
import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.broker.policy.Authorities;
import dev.fuzegate.broker.task.TaskAssignments;
import dev.fuzegate.broker.task.TaskAssignments.CurrentTask;
import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DecisionId;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.IntentId;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.ReservationId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.domain.adapter.PaymentsDeclarations;
import dev.fuzegate.domain.approval.ApprovalOpenings;
import dev.fuzegate.domain.approval.ApprovalRequirement;
import dev.fuzegate.domain.approval.DecisionFacts;
import dev.fuzegate.domain.execution.RefundServices;
import dev.fuzegate.domain.idempotency.IdempotencyClaim;
import dev.fuzegate.domain.idempotency.IdempotencyRetention;
import dev.fuzegate.domain.idempotency.IdempotencyScope;
import dev.fuzegate.domain.resolution.ResolutionRejection;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.domain.task.TaskReferenceResolver;
import dev.fuzegate.domain.task.TaskRejection;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.decision.PolicyDecision;
import dev.fuzegate.policy.decision.PolicyDecisionPoint;
import dev.fuzegate.policy.decision.PolicyReason;
import dev.fuzegate.policy.decision.PolicyRequest;
import dev.fuzegate.policy.decision.Target;
import dev.fuzegate.policy.decision.TaskState;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The broker's refund.create transaction (Phase 10), the source plan's fifteen steps on the
 * existing state machine, with no second path:
 *
 * <ol>
 *   <li>authentication and strict parsing (the controller, before this class);
 *   <li>the idempotency claim: a retry with the same key and request returns the existing action
 *       and never executes again; the same key with another request is a conflict;
 *   <li>trusted task assignment (the caller's task reference is only a hint), then the mandatory
 *       kill state;
 *   <li>resolution against the provider and the stored contract, by the credential-owning executor;
 *   <li>the write-once binding of the trusted resolved action (PROPOSED → VALIDATED);
 *   <li>capabilities, company policy, task scope and principal/workload authority at the Cedar
 *       decision point; the decision is recorded;
 *   <li>the trusted preview and exact-action approval, opened in the control plane (→
 *       AWAITING_APPROVAL; the agent polls, and never receives a grant);
 *   <li>after approval latency ({@link #advance}): the task, assignment, run, kill state, a fresh
 *       resolution and a fresh policy decision again, and the grant verified against the envelope
 *       rebuilt from that current state;
 *   <li>the atomic reservation (→ RESERVED);
 *   <li>the atomic dispatch-ready commit: grant claim, durable intent, outbox (→ INTENT_COMMITTED);
 *   <li>then the executor: scoped authority, the immediate kill check, the fence, constrained
 *       execution and the external receipt (steps 11–13, re-checking everything itself);
 *   <li>settlement and the effect ledger, and the controlled response release ({@link Settlement});
 *       an uncertain outcome is reconciled by key ({@link Reconciler}).
 * </ol>
 *
 * Every step is a transition of durable state, so the transaction resumes from wherever a crash
 * left it: {@link #advance} continues an action from its recorded state, repeating nothing that
 * committed and re-checking what may have changed. Nothing here runs while the platform's sensitive
 * dispatch guard is closed ({@code permit}), which it is in every running service until Phase 11's
 * independent kill path exists; component tests pass their own permit.
 */
public final class RefundTransaction {

  private static final Logger LOG = LoggerFactory.getLogger(RefundTransaction.class);

  /** Idempotency records outlive the provider's declared key window (ADR-0010). */
  static final IdempotencyRetention RETENTION = new IdempotencyRetention(Duration.ofDays(7));

  /** How long a committed execution envelope may wait for its dispatch. */
  static final Duration ENVELOPE_LIFETIME = Duration.ofMinutes(5);

  /**
   * No trusted risk-signal source exists in the pilot: every decision records risk level NONE at
   * revision 0, and the grant, the commit and the executor all compare that revision (C2 R1).
   */
  static final long RISK_REVISION = 0;

  /**
   * What the broker answers the agent.
   *
   * @param status HTTP status
   * @param action the action, when one exists (the body is its agent-facing status)
   * @param error the sanitized error code otherwise
   */
  public record Outcome(int status, Optional<ActionId> action, Optional<String> error) {
    static Outcome of(int status, ActionId action) {
      return new Outcome(status, Optional.of(action), Optional.empty());
    }

    static Outcome error(int status, String code) {
      return new Outcome(status, Optional.empty(), Optional.of(code));
    }
  }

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
  private final ExecutorId executorId;
  private final BooleanSupplier permit;
  private final Clock clock;

  public RefundTransaction(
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
    this.executorId = executorId;
    this.permit = permit;
    this.clock = clock;
  }

  /** Whether the platform permits this transaction at all (closed in every running service). */
  public boolean permitted() {
    return permit.getAsBoolean();
  }

  // ------------------------------------------------------------------------ steps 2-7: propose

  public Outcome propose(AuthenticatedRun run, ActionProposal proposal) throws SQLException {
    if (!permitted()) {
      return Outcome.error(403, "ACTION_NOT_ENABLED");
    }
    if (proposal.operation() != Operation.REFUND_CREATE) {
      return Outcome.error(400, "UNSUPPORTED_OPERATION");
    }
    RefundCreateArguments args = (RefundCreateArguments) proposal.arguments();

    // 2. Idempotency: a retry returns the existing action; nothing executes again.
    IdempotencyClaim claim =
        idempotency.claim(
            new IdempotencyScope(
                run.tenant(),
                run.principal(),
                run.workload(),
                Operation.REFUND_CREATE,
                proposal.idempotencyKey()),
            proposal.requestId(),
            proposal.requestDigest(),
            RETENTION);
    ActionId actionId;
    switch (claim) {
      case IdempotencyClaim.Conflict _ -> {
        return Outcome.error(409, "IDEMPOTENCY_CONFLICT");
      }
      case IdempotencyClaim.Existing existing -> {
        return Outcome.of(200, existing.record().action());
      }
      case IdempotencyClaim.Created created -> actionId = created.record().action();
    }
    Instant now = clock.instant();

    // 3. Trusted task assignment; the reference is a hint checked against stored bindings.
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

    // 4. Resolution by the credential-owning executor, under the stored contract version.
    ExecutorPort.Resolution resolved =
        executor.resolve(
            new RefundServices.ResolutionRequest(
                run.tenant(),
                bound.binding().taskId(),
                bound.binding().contractVersion(),
                run.environment(),
                args));
    ResolvedRefund refund;
    switch (resolved) {
      case ExecutorPort.Rejected r -> {
        return deny(actionId, ActionState.PROPOSED, r.reason(), 403, agentCode(r.reason()));
      }
      case ExecutorPort.Unavailable u -> {
        return deny(
            actionId, ActionState.PROPOSED, "RESOLUTION_UNAVAILABLE", 503, "TARGET_UNAVAILABLE");
      }
      case ExecutorPort.Resolved r -> refund = r.refund();
    }
    if (!refund.arguments().equals(args)
        || !refund.snapshot().tenant().equals(run.tenant())
        || !refund.snapshot().task().equals(bound.binding().taskId())
        || refund.snapshot().contractVersion() != bound.binding().contractVersion()) {
      return deny(actionId, ActionState.PROPOSED, "RESOLUTION_MISMATCH", 503, "TARGET_UNAVAILABLE");
    }

    // 5. The trusted resolved action, bound once.
    ResolvedAction action = action(actionId, proposal, run, bound.binding(), refund, now);
    store.bind(action, bound.lifecycleGeneration());
    store.move(actionId, ActionState.PROPOSED, ActionState.VALIDATED, "RESOLVED");

    // 6. Capabilities, company policy, task scope and authority.
    PolicyDecision decision =
        decide(action, run, bound.binding(), bound.lifecycleGeneration(), task, refund, now);
    if (decision.denied()) {
      decision.policy().ifPresent(p -> record(action, bound.lifecycleGeneration(), decision, p));
      return deny(
          actionId,
          ActionState.VALIDATED,
          decision.reason().name(),
          decision.reason().status(),
          decision.reason().agentFacingCode());
    }
    PolicyRef policyRef = decision.policy().orElseThrow();
    record(action, bound.lifecycleGeneration(), decision, policyRef);
    if (decision.allowedWithoutObligations()) {
      store.move(actionId, ActionState.VALIDATED, ActionState.READY, "ALLOWED");
      advance(actionId);
      return Outcome.of(202, actionId);
    }
    Optional<ApprovalRequirement> requirement =
        ApprovalRequirement.of(decision.obligations(), action.effect());
    if (decision.outcome() != DecisionOutcome.REQUIRE_APPROVAL || requirement.isEmpty()) {
      return deny(
          actionId,
          ActionState.VALIDATED,
          PolicyReason.OBLIGATION_UNSATISFIABLE.name(),
          PolicyReason.OBLIGATION_UNSATISFIABLE.status(),
          PolicyReason.OBLIGATION_UNSATISFIABLE.agentFacingCode());
    }

    // 7. The exact-action approval, opened in the control plane; the agent polls.
    store.move(actionId, ActionState.VALIDATED, ActionState.AWAITING_APPROVAL, "APPROVAL_REQUIRED");
    long kill = store.liveKillGeneration(run.tenant()).orElse(-1L);
    ApprovalEnvelope envelope =
        approvalEnvelope(
            action, refund, policyRef, kill, bound.lifecycleGeneration(), requirement.get().tier());
    ApprovalPort.Opening opening =
        approvals.open(
            new ApprovalOpenings(
                envelope, action, refund, facts(decision, policyRef), proposal.rationale()));
    return switch (opening) {
      case ApprovalPort.Opened _ -> Outcome.of(202, actionId);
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

  // ------------------------------------------------------------------------ steps 8-11: advance

  /** Where {@link #advance} left an action. */
  public enum Step {
    NOT_PERMITTED,
    NOTHING_TO_DO,
    WAITING_FOR_APPROVAL,
    RETRY_LATER,
    DENIED,
    CANCELLED,
    DISPATCH_REQUESTED
  }

  /**
   * Continues one refund from its durable state: after approval (fresh checks, then reserve), from
   * READY (reserve), RESERVED (commit) or INTENT_COMMITTED (ask the executor to dispatch). Every
   * durable step is idempotent, so a crash anywhere is resumed by calling this again.
   */
  public Step advance(ActionId actionId) throws SQLException {
    if (!permitted()) {
      return Step.NOT_PERMITTED;
    }
    Optional<ActionStore.ActionRow> row = store.action(actionId);
    if (row.isEmpty() || !Operation.REFUND_CREATE.wire().equals(row.get().operation())) {
      return Step.NOTHING_TO_DO;
    }
    return switch (row.get().state()) {
      case AWAITING_APPROVAL -> afterApproval(row.get());
      case READY -> reserveAndCommit(row.get(), ActionState.READY);
      case RESERVED -> reserveAndCommit(row.get(), ActionState.RESERVED);
      case INTENT_COMMITTED -> dispatchCommitted(actionId);
      default -> Step.NOTHING_TO_DO;
    };
  }

  /** Step 8: the approval, then everything material again after the human's latency. */
  private Step afterApproval(ActionStore.ActionRow row) throws SQLException {
    ActionId actionId = row.actionId();
    Optional<ActionStore.ApprovalRow> approval = store.latestApproval(actionId);
    if (approval.isEmpty() || !"APPROVED".equals(approval.get().status())) {
      // Pending, or already denied/expired/invalidated by the control plane (which moved the
      // action itself); nothing to do here.
      return Step.WAITING_FOR_APPROVAL;
    }
    if (approval.get().grant().isEmpty() || approval.get().revoked()) {
      return denyStep(actionId, ActionState.AWAITING_APPROVAL, "GRANT_NOT_CURRENT");
    }
    Optional<Fresh> fresh = freshChecks(row, ActionState.AWAITING_APPROVAL);
    if (fresh.isEmpty()) {
      return Step.DENIED;
    }
    Fresh f = fresh.get();
    if (f.decision().outcome() != DecisionOutcome.REQUIRE_APPROVAL) {
      // The decision point no longer asks for this approval: a new one is needed.
      return denyStep(actionId, ActionState.AWAITING_APPROVAL, "DECISION_CHANGED");
    }
    SignedGrant signed = approval.get().grant().get();
    if (!grantTierCovers(
        signed.grant().envelope().tier(), f.decision().obligations(), f.action().effect())) {
      // Plan PHASE 8: the fresh decision asks for a stronger approval than this grant carries.
      return denyStep(actionId, ActionState.AWAITING_APPROVAL, "APPROVAL_TIER_INSUFFICIENT");
    }
    ApprovalEnvelope current =
        approvalEnvelope(
            f.action(),
            f.refund(),
            f.policy(),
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
    // The re-evaluation is recorded as the decision that authorizes the commit (C2 R1).
    record(f.action(), f.taskGeneration(), f.decision(), f.policy());
    if (!store.move(
        actionId, ActionState.AWAITING_APPROVAL, ActionState.READY, "APPROVAL_VERIFIED")) {
      return Step.NOTHING_TO_DO;
    }
    return reserveAndCommit(store.action(actionId).orElseThrow(), ActionState.READY);
  }

  /**
   * The current trusted state an effect must still satisfy.
   *
   * @param action the kept resolved action
   * @param refund a fresh resolution against the provider
   * @param decision a fresh decision
   * @param policy its policy reference
   * @param killGeneration the live kill generation
   * @param taskGeneration the task's current lifecycle generation
   */
  private record Fresh(
      ResolvedAction action,
      ResolvedRefund refund,
      PolicyDecision decision,
      PolicyRef policy,
      long killGeneration,
      long taskGeneration) {}

  /**
   * Re-checks the task (ACTIVE, same version and generation, inside its window), the assignment,
   * the run and workload, the kill state, a fresh resolution (same targets, recipient and
   * destination) and a fresh policy decision. Any failure denies the action from {@code state}.
   */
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
    ExecutorPort.Resolution resolution =
        executor.resolve(
            new RefundServices.ResolutionRequest(
                identity.tenant(),
                action.task().taskId(),
                action.task().contractVersion(),
                run.get().environment(),
                (RefundCreateArguments) action.arguments()));
    if (!(resolution instanceof ExecutorPort.Resolved resolved)) {
      if (resolution instanceof ExecutorPort.Rejected rejected) {
        denyStep(actionId, state, rejected.reason());
      }
      return Optional.empty(); // unavailable: try again later, nothing changed
    }
    if (!resolved.refund().matches(action)) {
      denyStep(actionId, state, "TARGET_SET_CHANGED");
      return Optional.empty();
    }
    PolicyDecision decision =
        decide(
            action,
            authenticated,
            action.task(),
            row.generation().get(),
            task.get(),
            resolved.refund(),
            now);
    if (decision.denied()) {
      decision.policy().ifPresent(p -> record(action, row.generation().get(), decision, p));
      denyStep(actionId, state, decision.reason().name());
      return Optional.empty();
    }
    return Optional.of(
        new Fresh(
            action,
            resolved.refund(),
            decision,
            decision.policy().orElseThrow(),
            kill.get(),
            task.get().snapshot().lifecycleGeneration()));
  }

  /** Steps 9-10: the atomic reservation, then the atomic dispatch-ready commit. */
  private Step reserveAndCommit(ActionStore.ActionRow row, ActionState from) throws SQLException {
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
    // A fresh resolution for the resource versions the envelope binds (the executor re-checks).
    ExecutorPort.Resolution resolution =
        executor.resolve(
            new RefundServices.ResolutionRequest(
                action.identity().tenant(),
                action.task().taskId(),
                action.task().contractVersion(),
                store
                    .run(action.identity().run())
                    .map(ActionStore.RunRow::environment)
                    .orElseThrow(),
                (RefundCreateArguments) action.arguments()));
    if (!(resolution instanceof ExecutorPort.Resolved resolved)
        || !resolved.refund().matches(action)) {
      if (resolution instanceof ExecutorPort.Unavailable) {
        return Step.RETRY_LATER;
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
                  PaymentsDeclarations.SUPPORT,
                  PaymentsDeclarations.COST,
                  Optional.of(resolved.refund().snapshot().recipient())));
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
                List.copyOf(resolved.refund().resourceVersions()),
                decision.get().policy(),
                decision.get().riskRevision(),
                kill.get(),
                decision.get().lifecycleGeneration()),
            executorId,
            new ReservationId(reservation.get()),
            granted.flatMap(ActionStore.ApprovalRow::grant).map(g -> g.grant().id()),
            granted.flatMap(ActionStore.ApprovalRow::grant).map(g -> g.grant().envelopeDigest()),
            new IdempotencyKey(store.downstreamKey(actionId)),
            now.plus(ENVELOPE_LIFETIME));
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
        // An intent this action already committed (a lost reply) is dispatched as it was.
        if (store.committedOrder(actionId).isPresent()) {
          yield dispatchCommitted(actionId);
        }
        yield cancel(actionId, "COMMIT_" + refused.reason());
      }
      case IntentCommitter.Unknown _ -> Step.RETRY_LATER;
    };
  }

  /** Step 11: the committed order goes to the executor, which re-checks everything itself. */
  private Step dispatchCommitted(ActionId actionId) throws SQLException {
    Optional<DispatchOrder> order = store.committedOrder(actionId);
    return order.isEmpty() ? Step.NOTHING_TO_DO : dispatch(order.get());
  }

  private Step dispatch(DispatchOrder order) {
    ExecutorPort.Dispatch answer = executor.dispatch(order);
    LOG.info("dispatch requested: action={} answer={}", order.action().actionId().value(), answer);
    return Step.DISPATCH_REQUESTED;
  }

  // ------------------------------------------------------------------------ helpers

  private PolicyDecision decide(
      ResolvedAction action,
      AuthenticatedRun run,
      TaskBindingRef binding,
      long generation,
      CurrentTask task,
      ResolvedRefund refund,
      Instant now) {
    RefundCreateArguments args = (RefundCreateArguments) action.arguments();
    return policy.decide(
        new PolicyRequest(
            run.context(),
            CapabilityRegistry.PAYMENTS_ADAPTER,
            Operation.REFUND_CREATE,
            new Target(
                ResourceKind.ORDER,
                args.orderId(),
                Optional.of(refund.snapshot().customer()),
                Optional.of(args.amount())),
            new TaskState.Bound(binding, generation, task.snapshot(), task.contract()),
            authorities.load(run),
            List.of(),
            now));
  }

  private void record(
      ResolvedAction action, long generation, PolicyDecision decision, PolicyRef policyRef) {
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
              RISK_REVISION,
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
      ResolvedRefund refund,
      Instant now) {
    RefundCreateArguments args = (RefundCreateArguments) proposal.arguments();
    return new ResolvedAction(
        actionId,
        proposal.requestId(),
        proposal.idempotencyKey(),
        proposal.requestDigest(),
        new ActionIdentity(
            run.tenant(), run.principal(), run.workload(), run.run(), Optional.empty(), List.of()),
        binding,
        PaymentsDeclarations.ADAPTER,
        args,
        refund.targets(),
        Optional.of(refund.destination()),
        List.of(Capability.SPEND_MONEY),
        List.of(DataClass.PAYMENT, DataClass.CUSTOMER_PII),
        new EffectEstimate(Optional.of(args.amount()), 1, 1, 0, Reversibility.IRREVERSIBLE, true),
        now.truncatedTo(ChronoUnit.MILLIS));
  }

  ApprovalEnvelope approvalEnvelope(
      ResolvedAction action,
      ResolvedRefund refund,
      PolicyRef policy,
      long killGeneration,
      long taskGeneration,
      ApprovalTier tier) {
    return new ApprovalEnvelope(
        action.actionId(),
        action.actionDigest(),
        action.identity(),
        action.task(),
        new MutableStateBinding(
            List.copyOf(refund.resourceVersions()),
            policy,
            RISK_REVISION,
            killGeneration,
            taskGeneration),
        new EffectCeiling(
            action.effect().maxAmount(),
            action.effect().maxRecords(),
            action.effect().maxRecipients()),
        executorId,
        tier);
  }

  private static DecisionFacts facts(PolicyDecision decision, PolicyRef policy) {
    return new DecisionFacts(
        decision.outcome(),
        decision.reason().name(),
        decision.obligations(),
        policy,
        List.copyOf(decision.determiningPolicies()),
        "NONE",
        RISK_REVISION);
  }

  private Outcome deny(ActionId action, ActionState from, String reason, int status, String code)
      throws SQLException {
    store.move(action, from, ActionState.DENIED, reasonCode(reason));
    return new Outcome(status, Optional.of(action), Optional.of(code));
  }

  private Step denyStep(ActionId action, ActionState from, String reason) throws SQLException {
    store.move(action, from, ActionState.DENIED, reasonCode(reason));
    return Step.DENIED;
  }

  /** RESERVED → CANCELLED with the hold released: nothing was ever sent. */
  private Step cancel(ActionId action, String reason) {
    ledger.cancelBeforeIntent(action, reasonCode(reason));
    return Step.CANCELLED;
  }

  /**
   * Whether a grant of tier {@code granted} satisfies the approval the fresh {@code obligations}
   * require for {@code effect} (plan PHASE 8). False when they require no human approval at all:
   * the caller has already refused a decision that stopped requiring approval.
   */
  static boolean grantTierCovers(
      ApprovalTier granted, List<Obligation> obligations, EffectEstimate effect) {
    Optional<ApprovalRequirement> fresh = ApprovalRequirement.of(obligations, effect);
    return fresh.isPresent() && granted.compareTo(fresh.get().tier()) >= 0;
  }

  static String reasonCode(String reason) {
    String code = reason.length() > 64 ? reason.substring(0, 64) : reason;
    return code.matches("[A-Z][A-Z0-9_]{1,63}") ? code : "REFUSED";
  }

  /** The sanitized agent-facing code of an executor resolution rejection. */
  static String agentCode(String reason) {
    for (ResolutionRejection rejection : ResolutionRejection.values()) {
      if (rejection.name().equals(reason)) {
        return rejection.agentFacingCode();
      }
    }
    return "ACTION_DENIED";
  }
}
