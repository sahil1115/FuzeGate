package dev.fuzegate.executor.dispatch;

import static dev.fuzegate.executor.dispatch.DispatchRefusal.ACTION_MISMATCH;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.ALREADY_DISPATCHED;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.ASSIGNMENT_REVOKED;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.AUTHORIZATION_DENIED;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.AUTHORIZATION_MISMATCH;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.AUTHORIZATION_MISSING;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.DESTINATION_MISMATCH;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.ENVELOPE_EXPIRED;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.ENVELOPE_MISMATCH;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.ENVIRONMENT_MISMATCH;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.GRANT_BINDING_MISMATCH;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.GRANT_INVALID;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.GRANT_MISSING;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.GRANT_NOT_CLAIMED_BY_ATTEMPT;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.GRANT_NOT_CURRENT;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.GRANT_UNEXPECTED;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.IDEMPOTENCY_RECORD_MISMATCH;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.KILLED;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.KILL_GENERATION_STALE;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.KILL_LEASE_EXPIRED;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.KILL_STATE_UNAVAILABLE;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.POLICY_STALE;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.POLICY_UNAVAILABLE;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.PREREQUISITE_MISSING;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.RESEND_WINDOW_CLOSED;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.RESERVATION_NOT_HELD;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.RUN_NOT_ACTIVE;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.SCOPE_CHANGED;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.TARGET_VERSION_STALE;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.TASK_CONTRACT_MISMATCH;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.TASK_NOT_ACTIVE;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.TASK_STALE;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.UNSUPPORTED_OPERATION;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.WORKLOAD_REVOKED;
import static dev.fuzegate.executor.dispatch.DispatchRefusal.WRONG_EXECUTOR;

import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResourceVersion;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.executor.dispatch.DispatchResult.Refused;
import dev.fuzegate.executor.dispatch.DurableState.AttemptRow;
import dev.fuzegate.executor.dispatch.DurableState.Binding;
import dev.fuzegate.executor.dispatch.DurableState.GrantRow;
import dev.fuzegate.executor.dispatch.DurableState.IntentRow;
import dev.fuzegate.executor.kill.KillLiveness;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The executor's envelope checks (Phase 8, AT-MED-01, AT-TASK-23..26, TINV-12), as pure functions
 * of the order, the durable records and the executor's own configuration. Each returns the first
 * refusal, or empty when the order may proceed to the next step. None of them accepts a value from
 * the order without finding it in a durable record, and every value that can change after the
 * envelope was bound (task version and generation, assignment, run, reservation, grant status,
 * policy revision, kill generation, provider resource version) is compared with its current state.
 */
final class ExecutionChecks {

  /** Envelopes are treated as expired this long before their stated latest dispatch time. */
  static final Duration DISPATCH_SKEW = Duration.ofSeconds(5);

  private ExecutionChecks() {}

  /** Checks that need no records, for a refund dispatcher. */
  static Optional<Refused> envelope(
      DispatchOrder order,
      ExecutorId self,
      AdapterId adapter,
      RegisteredDestination destination,
      Instant now) {
    return envelope(order, self, Operation.REFUND_CREATE, adapter, destination, now);
  }

  /**
   * Checks that need no records: executor, expiry, operation, adapter and destination. Each
   * dispatcher serves exactly one operation through one adapter to one registered destination.
   */
  static Optional<Refused> envelope(
      DispatchOrder order,
      ExecutorId self,
      Operation operation,
      AdapterId adapter,
      RegisteredDestination destination,
      Instant now) {
    ExecutionEnvelope envelope = order.intent().envelope();
    ResolvedAction action = order.action();
    if (!envelope.executor().equals(self)) {
      return refuse(WRONG_EXECUTOR);
    }
    if (!now.plus(DISPATCH_SKEW).isBefore(envelope.notAfter())) {
      return refuse(ENVELOPE_EXPIRED);
    }
    if (action.operation() != operation
        || !action.adapter().equals(adapter)
        || action.arguments().operation() != operation) {
      return refuse(UNSUPPORTED_OPERATION);
    }
    if (!action.destination().equals(Optional.of(destination.resolved()))) {
      return refuse(DESTINATION_MISMATCH);
    }
    return Optional.empty();
  }

  /** The order against the durable records it names (no provider contact yet). */
  static Optional<Refused> durable(DispatchOrder order, DurableState s, ExecutorId self) {
    ExecutionEnvelope envelope = order.intent().envelope();
    ResolvedAction action = order.action();
    ActionIdentity identity = action.identity();
    String tenant = envelope.tenant().value();
    Binding bound =
        new Binding(
            envelope.task().taskId().value(),
            envelope.task().contractVersion(),
            envelope.task().contractDigest().value(),
            envelope.state().taskLifecycleGeneration());

    // The intent: the exact committed bytes, and every column.
    if (s.intent().isEmpty()) {
      return refuse(PREREQUISITE_MISSING, "INTENT");
    }
    IntentRow intent = s.intent().get();
    if (!intent.canonicalBody().equals(CanonicalJson.string(order.intent().toJson()))
        || !intent.envelopeDigest().equals(envelope.digest().value())
        || !intent.actionId().equals(envelope.actionId().value())
        || intent.attemptNumber() != order.intent().attemptNumber()
        || !intent.tenant().equals(tenant)
        || !intent.binding().equals(bound)
        || !intent.reservationId().equals(envelope.reservation().value())
        || !intent.grantId().equals(envelope.grant().map(g -> g.value()))
        || !intent.providerKey().equals(envelope.providerIdempotencyKey().value())) {
      return refuse(ENVELOPE_MISMATCH, "INTENT");
    }

    // The action: its write-once digest and task binding.
    if (s.action().isEmpty()) {
      return refuse(PREREQUISITE_MISSING, "ACTION");
    }
    DurableState.ActionRow row = s.action().get();
    if (!row.tenant().equals(tenant)
        || !row.operation().equals(action.operation().wire())
        || !row.actionDigest().equals(Optional.of(action.actionDigest().value()))
        || !row.binding().equals(Optional.of(bound))
        || !row.requestDigest().equals(action.requestDigest().value())
        || !row.idempotencyKey().equals(action.idempotencyKey().value())) {
      return refuse(ACTION_MISMATCH);
    }
    if (s.dispatchRecorded() || DISPATCHED_STATES.contains(row.state())) {
      return refuse(ALREADY_DISPATCHED);
    }
    if (!row.state().equals("INTENT_COMMITTED")) {
      return refuse(PREREQUISITE_MISSING, "INTENT_NOT_COMMITTED");
    }

    // The task: ACTIVE, at the bound version and generation, with a matching stored contract.
    if (s.task().isEmpty() || s.contract().isEmpty()) {
      return refuse(PREREQUISITE_MISSING, "TASK");
    }
    DurableState.TaskRow task = s.task().get();
    if (!task.tenant().equals(tenant)) {
      return refuse(TASK_CONTRACT_MISMATCH, "TENANT");
    }
    if (!task.lifecycleState().equals("ACTIVE")) {
      return refuse(TASK_NOT_ACTIVE, task.lifecycleState());
    }
    if (task.currentVersion() != bound.contractVersion()
        || task.generation() != bound.generation()) {
      return refuse(TASK_STALE);
    }
    DurableState.ContractRow stored = s.contract().get();
    if (stored.contract().isEmpty()
        || !stored.digest().equals(bound.contractDigest())
        || !stored.contract().get().contractDigest().value().equals(bound.contractDigest())
        || !stored.contract().get().taskId().equals(envelope.task().taskId())
        || stored.contract().get().contractVersion() != bound.contractVersion()
        || !stored.contract().get().tenant().equals(envelope.tenant())
        || stored.contract().get().environment() != stored.environment()) {
      return refuse(TASK_CONTRACT_MISMATCH);
    }
    TaskContract contract = stored.contract().get();
    if (!s.dbNow().isBefore(contract.validity().expiresAt())
        || s.dbNow().isBefore(contract.validity().notBefore())) {
      return refuse(TASK_NOT_ACTIVE, "OUTSIDE_VALIDITY");
    }

    // Assignment: the run, workload and binding from trusted infrastructure records.
    if (s.run().isEmpty()) {
      return refuse(PREREQUISITE_MISSING, "RUN");
    }
    DurableState.RunRow run = s.run().get();
    if (!run.tenant().equals(tenant)
        || !run.workload().equals(identity.workload().value())
        || !run.principal().equals(identity.initiatingPrincipal().value())) {
      return refuse(ASSIGNMENT_REVOKED, "RUN_IDENTITY");
    }
    if (!run.status().equals("ACTIVE") || !run.unexpired()) {
      return refuse(RUN_NOT_ACTIVE);
    }
    if (run.environment() != contract.environment()) {
      return refuse(ENVIRONMENT_MISMATCH);
    }
    if (!s.workloadActive()) {
      return refuse(WORKLOAD_REVOKED);
    }
    boolean named =
        contract.workloads().stream()
            .map(WorkloadBinding::workload)
            .anyMatch(w -> w.equals(identity.workload()));
    if (!s.bindingActive()
        || !named
        || !contract.initiatingPrincipal().equals(identity.initiatingPrincipal())) {
      return refuse(ASSIGNMENT_REVOKED);
    }

    // The committed idempotency record and its one downstream key.
    if (s.idempotency().isEmpty()) {
      return refuse(PREREQUISITE_MISSING, "IDEMPOTENCY_RECORD");
    }
    DurableState.IdempotencyRow record = s.idempotency().get();
    if (!record.tenant().equals(tenant)
        || !record.principal().equals(identity.initiatingPrincipal().value())
        || !record.workload().equals(identity.workload().value())
        || !record.operation().equals(action.operation().wire())
        || !record.key().equals(action.idempotencyKey().value())
        || !record.requestDigest().equals(action.requestDigest().value())
        || !record.downstreamKey().equals(envelope.providerIdempotencyKey().value())) {
      return refuse(IDEMPOTENCY_RECORD_MISMATCH);
    }
    if (!record.resendOpen()) {
      return refuse(RESEND_WINDOW_CLOSED);
    }

    // The reservation covering the effect.
    if (s.reservation().isEmpty()) {
      return refuse(PREREQUISITE_MISSING, "RESERVATION");
    }
    DurableState.ReservationRow reservation = s.reservation().get();
    if (!reservation.actionId().equals(envelope.actionId().value())
        || !reservation.tenant().equals(tenant)
        || !reservation.binding().equals(bound)
        || !reservation.runId().equals(identity.run().value())
        || !reservation.principal().equals(identity.initiatingPrincipal().value())
        || !reservation.workload().equals(identity.workload().value())) {
      return refuse(ENVELOPE_MISMATCH, "RESERVATION");
    }
    if (!reservation.state().equals("HELD") || !reservation.unexpired()) {
      return refuse(RESERVATION_NOT_HELD);
    }

    // The authorization: the latest decision, its policy and risk, and the current policy.
    if (s.decision().isEmpty()) {
      return refuse(AUTHORIZATION_MISSING);
    }
    Decision decision = s.decision().get();
    if (decision.outcome() == DecisionOutcome.DENY) {
      return refuse(AUTHORIZATION_DENIED);
    }
    if (!decision.actionId().equals(envelope.actionId())
        || !decision.actionDigest().equals(envelope.actionDigest())
        || !decision.tenant().equals(envelope.tenant())
        || !decision.task().equals(envelope.task())
        || decision.lifecycleGeneration() != bound.generation()
        || !decision.policy().equals(envelope.state().policy())
        || decision.riskRevision() != envelope.state().riskRevision()) {
      return refuse(AUTHORIZATION_MISMATCH);
    }
    if (s.activePolicy().isEmpty()) {
      return refuse(POLICY_UNAVAILABLE);
    }
    if (!s.activePolicy().get().equals(decision.policy())) {
      return refuse(POLICY_STALE);
    }

    // The approval: required exactly when the decision requires it, consumed by this attempt.
    boolean approvalRequired = decision.outcome() == DecisionOutcome.REQUIRE_APPROVAL;
    if (approvalRequired && envelope.grant().isEmpty()) {
      return refuse(GRANT_MISSING);
    }
    if (!approvalRequired && envelope.grant().isPresent()) {
      return refuse(GRANT_UNEXPECTED);
    }
    if (approvalRequired) {
      return grantRecord(order, s, self, bound);
    }
    return Optional.empty();
  }

  private static Optional<Refused> grantRecord(
      DispatchOrder order, DurableState s, ExecutorId self, Binding bound) {
    ExecutionEnvelope envelope = order.intent().envelope();
    if (s.grant().isEmpty()) {
      return refuse(PREREQUISITE_MISSING, "GRANT");
    }
    GrantRow grant = s.grant().get();
    SignedGrant signed = grant.signed();
    if (!grant.tenant().equals(envelope.tenant().value())
        || !grant.actionId().equals(envelope.actionId().value())
        || !grant.binding().equals(bound)
        || !grant.executorId().equals(self.value())
        || !signed.grant().id().equals(envelope.grant().get())
        || grant.revoked()
        || !grant.approvalStatus().equals(Optional.of("APPROVED"))) {
      return refuse(GRANT_NOT_CURRENT);
    }
    if (!grant.consumedBy().equals(Optional.of(order.intent().id().value()))) {
      return refuse(GRANT_NOT_CLAIMED_BY_ATTEMPT, "CONSUMED_BY_OTHER");
    }
    if (s.attempt().isEmpty()) {
      return refuse(GRANT_NOT_CLAIMED_BY_ATTEMPT, "NO_ATTEMPT");
    }
    AttemptRow attempt = s.attempt().get();
    if (!attempt.grantId().equals(signed.grant().id().value())
        || !attempt.executorId().equals(self.value())
        || !attempt.actionId().equals(envelope.actionId().value())
        || attempt.attemptNumber() != order.intent().attemptNumber()
        || !attempt.binding().equals(bound)
        || !attempt.envelopeDigest().equals(grant.envelopeDigest())) {
      return refuse(GRANT_NOT_CLAIMED_BY_ATTEMPT, "ATTEMPT_MISMATCH");
    }
    if (!grant.envelopeDigest().equals(signed.grant().envelopeDigest().value())
        || !envelope
            .approvalEnvelopeDigest()
            .equals(Optional.of(signed.grant().envelopeDigest()))) {
      return refuse(GRANT_BINDING_MISMATCH, "ENVELOPE_DIGEST");
    }
    return Optional.empty();
  }

  /** The tenant's kill state against the generation the envelope was bound to. */
  static Optional<Refused> kill(KillLiveness.KillState state, long boundGeneration) {
    return switch (state) {
      case KillLiveness.Unavailable u -> refuse(KILL_STATE_UNAVAILABLE, u.reason());
      // A moved generation is the permanent refusal; an unleased current one is transient.
      case KillLiveness.Unleased u ->
          u.generation() == boundGeneration
              ? refuse(KILL_LEASE_EXPIRED)
              : refuse(KILL_GENERATION_STALE);
      case KillLiveness.Halted h -> refuse(KILLED, h.reason());
      case KillLiveness.Live live ->
          live.generation() == boundGeneration ? Optional.empty() : refuse(KILL_GENERATION_STALE);
    };
  }

  /** A fresh resolution against the action and the versions the envelope was bound to. */
  static Optional<Refused> resolution(DispatchOrder order, ResolvedRefund fresh) {
    if (!fresh.matches(order.action())) {
      return refuse(SCOPE_CHANGED);
    }
    Set<ResourceVersion> bound = Set.copyOf(order.intent().envelope().state().resourceVersions());
    if (!Set.copyOf(fresh.resourceVersions()).equals(bound)) {
      return refuse(TARGET_VERSION_STALE);
    }
    return Optional.empty();
  }

  /**
   * The approval envelope as it stands now, rebuilt from trusted sources only: the durable action
   * digest and binding, the fresh provider versions, the recorded decision's policy and risk, the
   * current kill and task generations, the action's effect bound, this executor and the grant's
   * tier.
   */
  static ApprovalEnvelope currentApprovalEnvelope(
      DispatchOrder order,
      ResolvedRefund fresh,
      Decision decision,
      long killGeneration,
      long taskGeneration,
      ExecutorId self,
      SignedGrant signed) {
    return currentApprovalEnvelope(
        order, fresh.resourceVersions(), decision, killGeneration, taskGeneration, self, signed);
  }

  /** As above, with the fresh resource versions of any operation. */
  static ApprovalEnvelope currentApprovalEnvelope(
      DispatchOrder order,
      List<ResourceVersion> freshVersions,
      Decision decision,
      long killGeneration,
      long taskGeneration,
      ExecutorId self,
      SignedGrant signed) {
    ResolvedAction action = order.action();
    return new ApprovalEnvelope(
        action.actionId(),
        action.actionDigest(),
        action.identity(),
        action.task(),
        new MutableStateBinding(
            List.copyOf(freshVersions),
            decision.policy(),
            decision.riskRevision(),
            killGeneration,
            taskGeneration,
            order.intent().envelope().state().replyBinding()),
        new EffectCeiling(
            action.effect().maxAmount(),
            action.effect().maxRecords(),
            action.effect().maxRecipients()),
        self,
        signed.grant().envelope().tier());
  }

  /** The signed grant against the current approval envelope, immediately before the fence. */
  static Optional<Refused> grantSignature(
      GrantVerifier verifier,
      SignedGrant signed,
      ApprovalEnvelope current,
      ExecutorId self,
      Instant now) {
    GrantVerifier.Result result = verifier.verify(signed, current, self, now);
    if (result.valid()) {
      return Optional.empty();
    }
    GrantVerifier.Rejection rejection = result.rejection().orElseThrow();
    if (rejection == GrantVerifier.Rejection.BINDING_MISMATCH) {
      return refuse(GRANT_BINDING_MISMATCH, String.join(",", result.changedFields()));
    }
    return refuse(GRANT_INVALID, rejection.name());
  }

  static final Set<String> DISPATCHED_STATES =
      Set.of(
          "DISPATCHING",
          "SUCCEEDED",
          "FAILED_NO_EFFECT",
          "UNKNOWN",
          "CANCEL_REQUESTED",
          "CANCELLED",
          "RECONCILED");

  private static Optional<Refused> refuse(DispatchRefusal reason) {
    return Optional.of(Refused.of(reason));
  }

  private static Optional<Refused> refuse(DispatchRefusal reason, String detail) {
    return Optional.of(Refused.of(reason, detail));
  }
}
