package dev.fuzegate.domain.budget;

/**
 * Stable internal reasons a reservation, or an executor cap check, is refused (ADR-0011). {@link
 * #agentFacingCode()} sanitizes them: an agent learns that a limit applies, never how much of
 * another dimension's capacity remains.
 */
public enum BudgetRejection {
  /** A task or root-lineage ceiling (spend, effects, records, recipients) would be exceeded. */
  TASK_LIMIT_EXCEEDED("TASK_LIMIT_EXCEEDED"),
  /** A company limit (tenant, user, run, tool or destination) would be exceeded. */
  COMPANY_LIMIT_EXCEEDED("BUDGET_EXCEEDED"),
  /** No limit is configured for a dimension the action needs: missing means deny. */
  BUDGET_NOT_CONFIGURED("ACTION_DENIED"),
  /** No safe upper bound on the action's cost is available (no declaration, no maximum). */
  NO_SAFE_COST_BOUND("UNSUPPORTED_ACTION"),
  /** One action would change more records than the adapter or the task allows. */
  FAN_OUT_EXCEEDED("ACTION_DENIED"),
  /**
   * The effect reaches a recipient (it declares one, or it moves money or releases data) but no
   * trusted recipient reference was resolved, so its recipient could not be counted.
   */
  RECIPIENT_UNRESOLVED("ACTION_DENIED"),
  /** The amount is not in the currency of the applicable limit. */
  CURRENCY_MISMATCH("PRECONDITION_FAILED"),
  /** The task's wall-time limit (or contract validity) has passed. */
  TASK_TIME_EXCEEDED("TASK_NOT_ACTIVE"),
  /** The task is not ACTIVE, or the action is bound to a stale version or generation. */
  TASK_STATE_CHANGED("TASK_STATE_CHANGED"),
  /** The run has had too many consecutive actions without progress. */
  NO_PROGRESS_LIMIT("BUDGET_EXCEEDED"),
  /** Another attempt of the action would exceed the task's retry limit. */
  RETRY_LIMIT("BUDGET_EXCEEDED"),
  /** Delegated work, child runs and descendant tasks are not supported in the pilot. */
  DELEGATION_UNSUPPORTED("ACTION_DENIED"),
  /** The action is not in a state that may reserve (or its binding does not match). */
  ACTION_NOT_READY("ACTION_DENIED"),
  /**
   * Another refund of the same tenant and destination still holds an unreleased claim on the same
   * order or the same payment (LUW-P2). The agent sees only the generic denial.
   */
  TARGET_REFUND_UNRESOLVED("ACTION_DENIED"),
  /**
   * A refund's order, payment or destination could not be established uniquely, so no claim can be
   * made (LUW-P2): fail closed.
   */
  TARGET_UNRESOLVABLE("ACTION_DENIED"),
  /** The budget ledger could not be reached: no new metered or costly work (FS-03). */
  BUDGET_UNAVAILABLE("BUDGET_UNAVAILABLE");

  private final String agentFacingCode;

  BudgetRejection(String agentFacingCode) {
    this.agentFacingCode = agentFacingCode;
  }

  /** Sanitized code returned to agents. */
  public String agentFacingCode() {
    return agentFacingCode;
  }
}
