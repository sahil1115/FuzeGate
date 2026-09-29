package dev.fuzegate.domain.resolution;

import dev.fuzegate.domain.task.TaskRejection;

/**
 * Stable internal reason codes of trusted target resolution (ADR-0010). {@link #agentFacingCode()}
 * sanitizes them: everything that would tell an agent whether an out-of-scope resource exists, who
 * owns it or what it is worth collapses into the task-scope code.
 */
public enum ResolutionRejection {
  /** The task names the operation or target nowhere, or the owner is not a named customer. */
  TASK_SCOPE_VIOLATION(TaskRejection.TASK_SCOPE_VIOLATION.agentFacingCode(), false),
  TASK_ENVIRONMENT_MISMATCH(TaskRejection.TASK_ENVIRONMENT_MISMATCH.agentFacingCode(), false),
  /** The destination is not registered for the task's environment or class. */
  DESTINATION_NOT_ALLOWED("ACTION_DENIED", false),
  /** The protected system has no such resource for this tenant and these customers. */
  TARGET_NOT_FOUND(TaskRejection.TASK_SCOPE_VIOLATION.agentFacingCode(), false),
  /** The answer names another tenant or a differently spelled (aliased) resource. */
  TARGET_MISMATCH(TaskRejection.TASK_SCOPE_VIOLATION.agentFacingCode(), false),
  /** The payment the refund would go to is not the one the task allows. */
  PAYMENT_NOT_IN_SCOPE(TaskRejection.TASK_SCOPE_VIOLATION.agentFacingCode(), false),
  /** A SNAPSHOT selector has no approved snapshot, or the target is not in it. */
  SELECTOR_SNAPSHOT_MISSING(TaskRejection.TASK_SCOPE_VIOLATION.agentFacingCode(), false),
  /** The approved snapshot belongs to another contract version or selector. */
  SELECTOR_SNAPSHOT_STALE("TARGET_CHANGED", true),
  /** A BOUNDED_DYNAMIC selector currently resolves to more members than its cap. */
  SELECTOR_BOUND_EXCEEDED("ACTION_DENIED", false),
  /** The requested currency is not the order currency. */
  CURRENCY_MISMATCH("PRECONDITION_FAILED", false),
  /** The amount is above the refundable remaining amount. */
  AMOUNT_EXCEEDS_REFUNDABLE("PRECONDITION_FAILED", false),
  /** The resource version changed since it was bound (approval must be renewed). */
  RESOURCE_VERSION_CHANGED("TARGET_CHANGED", true),
  /** Owner, payment, recipient or destination changed since binding: a new approval is needed. */
  TARGET_SET_CHANGED("TARGET_CHANGED", true),
  /** The adapter cannot provide a semantic the operation requires (deny, never approximate). */
  ADAPTER_UNSUPPORTED("UNSUPPORTED_ACTION", false),
  /** The protected system could not be asked, or answered malformed data. */
  RESOLUTION_UNAVAILABLE("TARGET_UNAVAILABLE", false);

  private final String agentFacingCode;
  private final boolean requiresNewApproval;

  ResolutionRejection(String agentFacingCode, boolean requiresNewApproval) {
    this.agentFacingCode = agentFacingCode;
    this.requiresNewApproval = requiresNewApproval;
  }

  /** Sanitized code returned to agents. */
  public String agentFacingCode() {
    return agentFacingCode;
  }

  /** Whether a previously bound approval is void and a fresh resolution + approval is needed. */
  public boolean requiresNewApproval() {
    return requiresNewApproval;
  }
}
