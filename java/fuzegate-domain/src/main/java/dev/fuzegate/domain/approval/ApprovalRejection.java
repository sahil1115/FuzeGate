package dev.fuzegate.domain.approval;

/**
 * Stable reasons an approval, a vote, a grant or a task administration request is refused. Each
 * carries the HTTP status the control API answers with; the approver sees the code, never internal
 * detail. Cross-tenant objects are reported exactly like missing ones (no existence oracle).
 */
public enum ApprovalRejection {
  NOT_FOUND(404),
  /** The request is no longer PENDING (approved, denied, expired, cancelled or invalidated). */
  APPROVAL_CLOSED(409),
  APPROVAL_EXPIRED(409),
  /** A hard denial can never be turned into an approval request (AT-APPR-08). */
  HARD_DENIED(403),
  /** The decision required no approval: nothing to open. */
  APPROVAL_NOT_REQUIRED(409),
  SELF_APPROVAL_FORBIDDEN(403),
  INITIATOR_CONFIRMATION_REQUIRED(403),
  APPROVER_ROLE_MISSING(403),
  MFA_REQUIRED(403),
  AUTHENTICATION_STALE(401),
  ALREADY_DECIDED(409),
  CONFIRMATION_REQUIRED(422),
  CONFIRMATION_MISMATCH(422),
  /** The approver looked at a different preview than the current one. */
  PREVIEW_CHANGED(409),
  PREVIEW_UNAVAILABLE(503),
  RATE_LIMITED(429),
  /** The pending queue is full: the request is refused, never auto-approved. */
  QUEUE_FULL(429),
  /** The task changed version, generation or state: authority bound to the old one is void. */
  TASK_STALE(409),
  /** The action is not in the state the operation needs. */
  ACTION_STATE(409),
  /** The envelope, action or resolution disagree with what was stored. */
  BINDING_MISMATCH(409),
  /** Task administration: the actor lacks the role or the operation authority. */
  NOT_AUTHORIZED(403),
  /** Task administration: the contract is outside its reviewed template's bounds. */
  TEMPLATE_BOUNDS(422),
  /** Task administration: the draft needs clarification before it can become a contract. */
  CLARIFICATION_REQUIRED(422),
  /** Task administration: the base version or generation moved (compare-and-set failed). */
  CONFLICT(409),
  /** Task administration: an expansion is still inside its review delay. */
  NOT_YET_EFFECTIVE(409),
  /** Task administration: company policy does not permit the contract. */
  POLICY_REFUSED(403),
  /**
   * Workflow instantiation: this idempotency key was already used by the same workflow for a
   * different request. Nothing is created (D-G3-09).
   */
  IDEMPOTENCY_KEY_REUSED(409);

  private final int status;

  ApprovalRejection(int status) {
    this.status = status;
  }

  public int status() {
    return status;
  }
}
