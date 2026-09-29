package dev.fuzegate.domain.idempotency;

import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.TaskId;
import java.util.Optional;
import java.util.Set;

/**
 * Binds a send to its committed idempotency record (ADR-0010). A provider request may carry a
 * downstream key only when the committed record of the action's own scope (tenant, principal,
 * workload, operation, caller key) was created for exactly this action and this canonical request,
 * and the store's clock says the resend window is still open. Every attempt, retry and recovery
 * therefore uses the one stored key.
 */
public final class SendBinding {

  private SendBinding() {}

  /** The idempotency scope of a trusted resolved action. */
  public static IdempotencyScope scopeOf(ResolvedAction action) {
    return new IdempotencyScope(
        action.identity().tenant(),
        action.identity().initiatingPrincipal(),
        action.identity().workload(),
        action.operation(),
        action.idempotencyKey());
  }

  /**
   * The canonical request digests the action can have come from. The task reference in a proposal
   * is only a lookup hint and, when present, must name the assigned task, so it is either absent or
   * the action's task.
   */
  public static Set<Digest> canonicalRequestDigests(ResolvedAction action) {
    return Set.of(
        proposal(action, Optional.empty()).requestDigest(),
        proposal(action, Optional.of(action.task().taskId())).requestDigest());
  }

  /** Why the committed record does not authorize sending this action now; empty if it does. */
  public static Optional<SendRejection> check(
      ResolvedAction action, Optional<IdempotencyRecords.Committed> committed) {
    if (!canonicalRequestDigests(action).contains(action.requestDigest())) {
      return Optional.of(SendRejection.NOT_CANONICAL_REQUEST);
    }
    if (committed.isEmpty()) {
      return Optional.of(SendRejection.RECORD_MISSING);
    }
    IdempotencyRecord record = committed.get().record();
    if (!record.scope().equals(scopeOf(action))) {
      return Optional.of(SendRejection.RECORD_SCOPE_MISMATCH);
    }
    if (!record.action().equals(action.actionId())) {
      return Optional.of(SendRejection.RECORD_FOR_ANOTHER_ACTION);
    }
    if (!record.requestDigest().equals(action.requestDigest())) {
      return Optional.of(SendRejection.REQUEST_DIGEST_MISMATCH);
    }
    if (!record.resendAllowed(committed.get().readAt())) {
      return Optional.of(SendRejection.RESEND_WINDOW_CLOSED);
    }
    return Optional.empty();
  }

  private static ActionProposal proposal(ResolvedAction action, Optional<TaskId> taskRef) {
    return new ActionProposal(
        action.requestId(), action.idempotencyKey(), taskRef, action.arguments(), Optional.empty());
  }
}
