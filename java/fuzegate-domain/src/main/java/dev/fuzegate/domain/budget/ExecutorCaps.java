package dev.fuzegate.domain.budget;

import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ReservationState;
import java.time.Instant;
import java.util.Optional;

/**
 * The caps the executor re-checks immediately before an attempt (ADR-0011; wired into the executor
 * envelope checks in Phase 8). Every applicable cap must hold: the attempt must be covered by this
 * action's own HELD reservation, within the task's retry and wall-time limits, and no larger than
 * what was reserved (amount, records, recipients, irreversibility).
 */
public final class ExecutorCaps {

  private ExecutorCaps() {}

  /**
   * What the action's reservation covers.
   *
   * @param action the action it belongs to
   * @param state reservation state
   * @param maxAttempts execution attempts allowed
   * @param taskDeadline task wall-time deadline
   * @param spend reserved money, if any
   * @param records reserved records
   * @param recipients reserved recipients for this action
   * @param irreversible whether an irreversible effect was reserved
   */
  public record Covered(
      ActionId action,
      ReservationState state,
      int maxAttempts,
      Instant taskDeadline,
      Optional<Money> spend,
      long records,
      long recipients,
      boolean irreversible) {

    public Covered {
      Checks.present(action, "action_id");
      Checks.present(state, "state");
      Checks.range(maxAttempts, 1, 6, "max_attempts");
      Checks.present(taskDeadline, "task_deadline");
      Checks.present(spend, "spend");
      Checks.range(records, 0, 1_000_000, "records");
      Checks.range(recipients, 0, 1_000, "recipients");
    }
  }

  /**
   * One intended attempt.
   *
   * @param action action
   * @param attempt attempt number (1-based)
   * @param spend money it would move, if any
   * @param records records it would change
   * @param recipients recipients it would reach
   * @param irreversible whether its effect is irreversible
   */
  public record Attempt(
      ActionId action,
      int attempt,
      Optional<Money> spend,
      long records,
      long recipients,
      boolean irreversible) {

    public Attempt {
      Checks.present(action, "action_id");
      Checks.range(attempt, 1, 16, "attempt");
      Checks.present(spend, "spend");
      Checks.range(records, 0, 1_000_000, "records");
      Checks.range(recipients, 0, 1_000, "recipients");
    }
  }

  /** Why the attempt must not proceed; empty when every cap holds. */
  public static Optional<BudgetRejection> check(Covered covered, Attempt attempt, Instant now) {
    if (!covered.action().equals(attempt.action()) || covered.state() != ReservationState.HELD) {
      return Optional.of(BudgetRejection.ACTION_NOT_READY);
    }
    if (attempt.attempt() > covered.maxAttempts()) {
      return Optional.of(BudgetRejection.RETRY_LIMIT);
    }
    if (!now.isBefore(covered.taskDeadline())) {
      return Optional.of(BudgetRejection.TASK_TIME_EXCEEDED);
    }
    if (attempt.spend().isPresent()) {
      Money wanted = attempt.spend().get();
      if (covered.spend().isEmpty()) {
        return Optional.of(BudgetRejection.NO_SAFE_COST_BOUND);
      }
      if (!wanted.currency().equals(covered.spend().get().currency())) {
        return Optional.of(BudgetRejection.CURRENCY_MISMATCH);
      }
      if (!wanted.notGreaterThan(covered.spend().get())) {
        return Optional.of(BudgetRejection.TASK_LIMIT_EXCEEDED);
      }
    }
    if (attempt.records() > covered.records()
        || attempt.recipients() > covered.recipients()
        || (attempt.irreversible() && !covered.irreversible())) {
      return Optional.of(BudgetRejection.TASK_LIMIT_EXCEEDED);
    }
    return Optional.empty();
  }
}
