package dev.fuzegate.broker.api;

import dev.fuzegate.broker.action.ActionStatuses;
import dev.fuzegate.broker.action.BrokerWorkers;
import dev.fuzegate.broker.action.RecoveryHoldReconciler;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.action.ReplyTransaction;
import dev.fuzegate.broker.identity.WorkloadAuthenticator;
import dev.fuzegate.broker.policy.AdmissionLimiter;
import dev.fuzegate.broker.policy.PolicyRuntime;
import dev.fuzegate.broker.read.AccessRecords;
import dev.fuzegate.broker.read.SupportReadService;
import dev.fuzegate.broker.task.TaskStatuses;
import dev.fuzegate.platform.capacity.Bulkhead;
import dev.fuzegate.platform.metrics.SafeMetrics;
import java.util.Optional;

/**
 * The broker's agent-facing capabilities. Empty when identity is not configured: every agent
 * request is then refused; there is no unauthenticated or "development" fallback.
 */
public final class BrokerApi implements AutoCloseable {

  /**
   * Wiring of an enabled API.
   *
   * @param authenticator workload authentication
   * @param reads the support.read pipeline
   * @param records access records
   * @param admission per-workload admission limit
   * @param policy the policy runtime
   * @param statuses agent-facing action status (read only)
   * @param tasks agent-facing assigned-task status (read only, Phase 15)
   * @param actions the refund transaction, when configured (refused while the guard is closed)
   * @param capacity the agent capacity partition (Phase 17): bounded concurrency and waiting
   * @param metrics closed-catalogue operational metrics (Phase 17)
   */
  record Enabled(
      WorkloadAuthenticator authenticator,
      SupportReadService reads,
      AccessRecords records,
      AdmissionLimiter admission,
      PolicyRuntime policy,
      ActionStatuses statuses,
      TaskStatuses tasks,
      Optional<Actions> actions,
      Bulkhead capacity,
      SafeMetrics metrics) {

    /** The Phase 16 wiring with the default agent capacity partition and fresh metrics. */
    Enabled(
        WorkloadAuthenticator authenticator,
        SupportReadService reads,
        AccessRecords records,
        AdmissionLimiter admission,
        PolicyRuntime policy,
        ActionStatuses statuses,
        TaskStatuses tasks,
        Optional<Actions> actions) {
      this(
          authenticator,
          reads,
          records,
          admission,
          policy,
          statuses,
          tasks,
          actions,
          defaultCapacity(),
          new SafeMetrics());
    }
  }

  /** The default agent capacity partition (the pilot configuration's declared values). */
  static Bulkhead defaultCapacity() {
    return new Bulkhead("agent", 32, 32, java.time.Duration.ofMillis(250));
  }

  /**
   * The refund transaction and its background steps.
   *
   * @param transaction the refund transaction
   * @param replies the reply transaction (Phase 12), when configured
   * @param workers their background steps
   * @param recovery restore recovery-hold reconciliation (Phase 17), run even while dispatch is
   *     closed
   */
  record Actions(
      RefundTransaction transaction,
      Optional<ReplyTransaction> replies,
      BrokerWorkers workers,
      Optional<RecoveryHoldReconciler> recovery) {

    /** Without recovery-hold reconciliation (test hosts that tick it themselves). */
    Actions(
        RefundTransaction transaction, Optional<ReplyTransaction> replies, BrokerWorkers workers) {
      this(transaction, replies, workers, Optional.empty());
    }
  }

  private final Optional<Enabled> enabled;

  BrokerApi(Optional<Enabled> enabled) {
    this.enabled = enabled;
  }

  Optional<Enabled> enabled() {
    return enabled;
  }

  public boolean isEnabled() {
    return enabled.isPresent();
  }

  /** The broker's background steps, when the refund transaction is configured. */
  public Optional<BrokerWorkers> workers() {
    return enabled.flatMap(Enabled::actions).map(Actions::workers);
  }

  /** Restore recovery-hold reconciliation, when the refund transaction is configured. */
  public Optional<RecoveryHoldReconciler> recovery() {
    return enabled.flatMap(Enabled::actions).flatMap(Actions::recovery);
  }

  /** Stops the policy runtime and its evaluator processes. */
  @Override
  public void close() {
    enabled.ifPresent(e -> e.policy().close());
  }

  /** Whether a verified policy bundle is active (POLICY_EVALUATOR dependency). */
  public boolean policyReady() {
    return enabled.map(e -> e.policy().ready()).orElse(false);
  }
}
