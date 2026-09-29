package dev.fuzegate.platform.dispatch;

/**
 * Security dependencies that must all be READY before any sensitive dispatch may be enabled (source
 * plan section 16, INV-04, TINV-12). Each is implemented by a later phase; until then it reports
 * {@link DependencyState#NOT_IMPLEMENTED}.
 */
public enum SecurityDependency {
  WORKLOAD_IDENTITY("Workload identity verification", 3),
  POLICY_EVALUATOR("Signed Cedar policy evaluation and obligations", 4),
  BUDGET_LEDGER("Atomic budgets and side-effect ledger", 6),
  APPROVALS("Exact-action approval grants", 7),
  TASK_CONTRACTS("Task Contract assignment, scope and lifecycle", 7),
  CREDENTIAL_PROVIDER("Executor-only credential custody", 8),
  DURABLE_INTENT("Durable intent and evidence journal", 9),
  KILL_STATE("Independent kill generation and leases", 11),
  DATA_RELEASE("Data-release and output controls", 12),
  RECOVERY_FENCE("Restore fencing: no dispatch while a recovery fence is up", 17);

  private final String description;
  private final int implementingPhase;

  SecurityDependency(String description, int implementingPhase) {
    this.description = description;
    this.implementingPhase = implementingPhase;
  }

  public String description() {
    return description;
  }

  public int implementingPhase() {
    return implementingPhase;
  }
}
