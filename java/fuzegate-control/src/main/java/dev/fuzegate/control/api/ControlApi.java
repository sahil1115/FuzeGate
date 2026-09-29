package dev.fuzegate.control.api;

import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.human.OidcVerifier;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.control.task.TaskAdministration;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.TokenVerifier;
import java.util.Optional;

/**
 * The configured control API, or nothing (every request refused).
 *
 * @param enabled the wired services, when configured
 */
public record ControlApi(Optional<Enabled> enabled) {

  /**
   * Wired services.
   *
   * @param humans human OIDC verifier
   * @param tx transactions
   * @param approvals exact-action approvals
   * @param tasks task administration
   * @param workflows trusted-workflow token verification, if configured
   * @param brokers broker service token verification, if configured (Phase 10)
   */
  public record Enabled(
      OidcVerifier humans,
      Transactions tx,
      ApprovalService approvals,
      TaskAdministration tasks,
      Optional<Workflows> workflows,
      Optional<Brokers> brokers) {}

  /**
   * Broker service token verification for the internal approval-opening route.
   *
   * @param verifier pinned-key verifier for the control service profile
   * @param replay single-use guard
   */
  public record Brokers(TokenVerifier verifier, ReplayGuard replay) {}

  /**
   * Workflow token verification.
   *
   * @param verifier pinned-key verifier for the workflow profile
   * @param replay single-use guard
   */
  public record Workflows(TokenVerifier verifier, ReplayGuard replay) {}
}
