package dev.fuzegate.policy.decision;

import dev.fuzegate.domain.task.TaskRejection;

/**
 * Stable internal reason codes of the policy decision point (ADR-0006 section 8, ADR-0009). They
 * are recorded in trusted records; {@link #agentFacingCode()} sanitizes them so an agent learns
 * neither another task's existence or resources, nor which policy, key or authority denied it.
 */
public enum PolicyReason {
  /** ALLOW or REQUIRE_APPROVAL: every authority permitted the action. */
  POLICY_ALLOWED(200, "OK"),
  UNSUPPORTED_ACTION(403, "UNSUPPORTED_ACTION"),
  CAPABILITY_DENIED(403, "ACTION_DENIED"),
  DELEGATION_UNSUPPORTED(403, "ACTION_DENIED"),
  TASK_MISSING(403, TaskRejection.TASK_MISSING.agentFacingCode()),
  TASK_NOT_ASSIGNED(403, TaskRejection.TASK_NOT_ASSIGNED.agentFacingCode()),
  TASK_NOT_ACTIVE(403, TaskRejection.TASK_NOT_ACTIVE.agentFacingCode()),
  TASK_ENVIRONMENT_MISMATCH(403, TaskRejection.TASK_ENVIRONMENT_MISMATCH.agentFacingCode()),
  TASK_VERSION_STALE(403, TaskRejection.TASK_VERSION_STALE.agentFacingCode()),
  TASK_GENERATION_STALE(403, TaskRejection.TASK_GENERATION_STALE.agentFacingCode()),
  TASK_SCOPE_VIOLATION(403, TaskRejection.TASK_SCOPE_VIOLATION.agentFacingCode()),
  PRINCIPAL_NOT_AUTHORIZED(403, "ACTION_DENIED"),
  WORKLOAD_NOT_AUTHORIZED(403, "ACTION_DENIED"),
  RISK_BLOCKED(403, "ACTION_DENIED"),
  /** Company Cedar policy denied (default deny or a forbid); final. */
  POLICY_DENIED(403, "ACTION_DENIED"),
  /** No active, verified bundle for the tenant and environment. */
  POLICY_UNAVAILABLE(503, "POLICY_UNAVAILABLE"),
  /** The active bundle is past its validity. */
  POLICY_STALE(503, "POLICY_UNAVAILABLE"),
  /** The evaluator reported an error or diagnostic: a broken forbid is never ignored. */
  POLICY_EVALUATION_ERROR(503, "POLICY_UNAVAILABLE"),
  /** The evaluator exceeded its hard deadline and was terminated. */
  POLICY_TIMEOUT(503, "POLICY_UNAVAILABLE"),
  /** The bundle has no base obligation rule for the operation. */
  OBLIGATIONS_MISSING(403, "ACTION_DENIED"),
  /** An obligation threshold cannot be compared with the amount (different currency). */
  OBLIGATION_CURRENCY_MISMATCH(403, "ACTION_DENIED"),
  /** The path cannot satisfy a required obligation (e.g. approval before Phase 7). */
  OBLIGATION_UNSATISFIABLE(403, "APPROVAL_REQUIRED");

  private final int status;
  private final String agentFacingCode;

  PolicyReason(int status, String agentFacingCode) {
    this.status = status;
    this.agentFacingCode = agentFacingCode;
  }

  /** HTTP status for the agent-facing answer. */
  public int status() {
    return status;
  }

  /** Sanitized code returned to agents. */
  public String agentFacingCode() {
    return agentFacingCode;
  }

  public static PolicyReason of(TaskRejection rejection) {
    return switch (rejection) {
      case TASK_MISSING -> TASK_MISSING;
      case TASK_NOT_ASSIGNED -> TASK_NOT_ASSIGNED;
      case TASK_NOT_ACTIVE -> TASK_NOT_ACTIVE;
      case TASK_ENVIRONMENT_MISMATCH -> TASK_ENVIRONMENT_MISMATCH;
      case TASK_VERSION_STALE -> TASK_VERSION_STALE;
      case TASK_GENERATION_STALE -> TASK_GENERATION_STALE;
      case TASK_SCOPE_VIOLATION -> TASK_SCOPE_VIOLATION;
    };
  }
}
