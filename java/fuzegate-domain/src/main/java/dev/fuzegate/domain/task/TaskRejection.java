package dev.fuzegate.domain.task;

/**
 * Stable internal task reason codes (ADR-0006). {@link #agentFacingCode()} sanitizes them so an
 * agent cannot learn whether another task, or another tenant's task, exists.
 */
public enum TaskRejection {
  /** No trusted assignment for this run, or several and no hint to choose between them. */
  TASK_MISSING,
  /** The hinted task is not assigned to this run (it may or may not exist; never disclosed). */
  TASK_NOT_ASSIGNED,
  /** Assigned but not ACTIVE (DRAFT, PAUSED, COMPLETED, EXPIRED, REVOKED) or outside validity. */
  TASK_NOT_ACTIVE,
  TASK_ENVIRONMENT_MISMATCH,
  /** A bound contract version/digest is no longer current. */
  TASK_VERSION_STALE,
  /** A bound lifecycle generation is no longer current (pause, resume or other transition). */
  TASK_GENERATION_STALE,
  /** The operation or target resource is outside the task contract's deterministic scope. */
  TASK_SCOPE_VIOLATION;

  /** Sanitized code returned to agents. */
  public String agentFacingCode() {
    return switch (this) {
      case TASK_MISSING, TASK_NOT_ASSIGNED -> "TASK_UNAVAILABLE";
      case TASK_NOT_ACTIVE -> "TASK_NOT_ACTIVE";
      case TASK_ENVIRONMENT_MISMATCH -> "TASK_ENVIRONMENT_MISMATCH";
      case TASK_VERSION_STALE, TASK_GENERATION_STALE -> "TASK_STATE_CHANGED";
      case TASK_SCOPE_VIOLATION -> "TASK_SCOPE_VIOLATION";
    };
  }
}
