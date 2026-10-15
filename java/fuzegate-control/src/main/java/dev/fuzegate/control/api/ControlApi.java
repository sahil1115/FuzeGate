package dev.fuzegate.control.api;

import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.human.OidcVerifier;
import dev.fuzegate.control.store.TokenConsumption;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.control.task.TaskAdministration;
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
   * @param tokens shared single use of workflow and broker service tokens (D-G3-01 slice A)
   * @param workflows trusted-workflow token verification, if configured
   * @param brokers broker service token verification, if configured (Phase 10)
   */
  public record Enabled(
      OidcVerifier humans,
      Transactions tx,
      ApprovalService approvals,
      TaskAdministration tasks,
      TokenConsumption tokens,
      Optional<Workflows> workflows,
      Optional<Brokers> brokers) {}

  /**
   * Broker service token verification for the internal approval-opening route. Single use is
   * recorded in the database ({@link Enabled#tokens}), never in memory.
   *
   * @param verifier pinned-key verifier for the control service profile
   */
  public record Brokers(TokenVerifier verifier) {}

  /**
   * Workflow token verification. Single use is recorded in the database ({@link Enabled#tokens}),
   * never in memory.
   *
   * @param verifier pinned-key verifier for the workflow profile
   */
  public record Workflows(TokenVerifier verifier) {}
}
