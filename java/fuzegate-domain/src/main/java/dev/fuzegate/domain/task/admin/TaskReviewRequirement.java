package dev.fuzegate.domain.task.admin;

import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.approval.ApprovalRequirement;
import dev.fuzegate.domain.approval.ConfirmationField;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Who must review a task activation, resumption or amendment, by risk (TINV-09, TINV-10). The
 * review is a separate permission and a separate record from exact-action approval; the vote rules
 * are the same {@link dev.fuzegate.domain.approval.ApprovalRules}, with the draft's author or the
 * change's requester in the place of the initiating principal.
 *
 * <ul>
 *   <li>HIGH risk: the contract may cause effects (refunds, replies, model calls), may spend money,
 *       or names PRODUCTION.
 *   <li>Activation or resumption, LOW risk: one reviewer holding the role.
 *   <li>Activation or resumption, HIGH risk: the reviewer is not the author, presents MFA and types
 *       the task id, environment and spend ceiling; PRODUCTION needs two reviewers.
 *   <li>Narrowing: one reviewer holding the role, applied at once (the requester may review it).
 *   <li>Expansion: as HIGH-risk activation, whatever the risk, then a review delay before it takes
 *       effect.
 * </ul>
 *
 * @param kind what is reviewed
 * @param risk risk class of the resulting contract
 * @param votes the vote rules, expressed as an approval requirement
 * @param delay how long after approval the result may take effect
 */
public record TaskReviewRequirement(
    Kind kind, Risk risk, ApprovalRequirement votes, Duration delay) {

  /** Reviewed subjects. */
  public enum Kind {
    ACTIVATION,
    RESUMPTION,
    NARROWING,
    EXPANSION
  }

  /** Risk classes. */
  public enum Risk {
    LOW,
    HIGH
  }

  static final Set<Operation> EFFECT_OPERATIONS =
      EnumSet.of(Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY, Operation.MODEL_GENERATE);

  public static Risk risk(TaskContract contract) {
    boolean effects = contract.allowedOperations().stream().anyMatch(EFFECT_OPERATIONS::contains);
    return effects
            || contract.ceilings().maxTotalSpend().isPresent()
            || contract.environment() == Environment.PRODUCTION
        ? Risk.HIGH
        : Risk.LOW;
  }

  public static TaskReviewRequirement activation(TaskContract contract) {
    return of(Kind.ACTIVATION, contract, Duration.ZERO);
  }

  /** Resuming a paused task needs the same review as activating it, plus fresh validation. */
  public static TaskReviewRequirement resumption(TaskContract contract) {
    return of(Kind.RESUMPTION, contract, Duration.ZERO);
  }

  public static TaskReviewRequirement change(
      ContractChange change, TaskContract next, Duration expansionDelay) {
    if (change.changeClass() == ContractChange.ChangeClass.NARROWING) {
      return new TaskReviewRequirement(
          Kind.NARROWING,
          risk(next),
          new ApprovalRequirement(ApprovalTier.PRIVILEGED, 1, false, true, true, false, List.of()),
          Duration.ZERO);
    }
    if (expansionDelay.isNegative()) {
      throw new IllegalArgumentException("delay");
    }
    return of(Kind.EXPANSION, next, expansionDelay);
  }

  private static TaskReviewRequirement of(Kind kind, TaskContract contract, Duration delay) {
    Risk risk = risk(contract);
    int reviewers = contract.environment() == Environment.PRODUCTION ? 2 : 1;
    boolean strict = risk == Risk.HIGH || kind == Kind.EXPANSION;
    if (!strict) {
      return new TaskReviewRequirement(
          kind,
          risk,
          new ApprovalRequirement(
              reviewers == 2 ? ApprovalTier.DUAL_CONTROL : ApprovalTier.PRIVILEGED,
              reviewers,
              false,
              reviewers == 1,
              true,
              false,
              List.of()),
          delay);
    }
    List<ConfirmationField> typed = new ArrayList<>();
    typed.add(ConfirmationField.TASK);
    typed.add(ConfirmationField.ENVIRONMENT);
    if (contract.ceilings().maxTotalSpend().isPresent()) {
      typed.add(ConfirmationField.TOTAL_SPEND);
    }
    return new TaskReviewRequirement(
        kind,
        risk,
        new ApprovalRequirement(
            reviewers == 2 ? ApprovalTier.DUAL_CONTROL : ApprovalTier.SEPARATION_OF_DUTIES,
            reviewers,
            false,
            false,
            true,
            true,
            typed),
        delay);
  }
}
