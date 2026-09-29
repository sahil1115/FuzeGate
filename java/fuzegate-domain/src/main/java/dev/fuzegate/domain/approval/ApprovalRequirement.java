package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Reversibility;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * What an exact-action approval needs, derived only from the composed policy obligations and the
 * trusted effect estimate (source plan section 7, INV-06). The agent's wording, the length of its
 * command and its rationale are not inputs, so none of them can lower the requirement.
 *
 * <ul>
 *   <li>USER_CONFIRMATION: the initiating principal confirms personally.
 *   <li>PRIVILEGED: one approver holding the operation's approver role, with MFA.
 *   <li>SEPARATION_OF_DUTIES: as PRIVILEGED, and the initiating principal may not approve.
 *   <li>DUAL_CONTROL: two distinct approvers, neither of them the initiating principal.
 * </ul>
 *
 * Typed confirmation of the key fields is required for every privileged approval of an effect that
 * moves money or cannot be reversed, and whenever an obligation asks for it.
 *
 * @param tier strongest approval tier among the obligations
 * @param approvalsRequired distinct approvals needed (1 or 2)
 * @param initiatorMustApprove only the initiating principal may approve (USER_CONFIRMATION)
 * @param selfApprovalAllowed whether the initiating principal may be an approver
 * @param approverRoleRequired whether approvers need the operation's approver role
 * @param mfaRequired whether approvers must present verified MFA
 * @param typedConfirmation fields the approver must type (empty when none)
 */
public record ApprovalRequirement(
    ApprovalTier tier,
    int approvalsRequired,
    boolean initiatorMustApprove,
    boolean selfApprovalAllowed,
    boolean approverRoleRequired,
    boolean mfaRequired,
    List<ConfirmationField> typedConfirmation) {

  /** Obligation types that are forms of human approval. */
  static final Set<ObligationType> APPROVAL_TYPES =
      EnumSet.of(
          ObligationType.EXACT_ACTION_APPROVAL,
          ObligationType.DUAL_CONTROL,
          ObligationType.TYPED_CONFIRMATION,
          ObligationType.SEPARATION_OF_DUTIES);

  public ApprovalRequirement {
    typedConfirmation = List.copyOf(typedConfirmation);
    if (approvalsRequired < 1 || approvalsRequired > 2) {
      throw new IllegalArgumentException("one or two approvals");
    }
  }

  /**
   * The requirement for these obligations and this effect, or empty when no human approval is
   * required (every approval obligation is AUTOMATIC or there is none).
   */
  public static Optional<ApprovalRequirement> of(
      List<Obligation> obligations, EffectEstimate effect) {
    ApprovalTier tier = ApprovalTier.AUTOMATIC;
    boolean typedObligation = false;
    for (Obligation obligation : obligations) {
      if (!APPROVAL_TYPES.contains(obligation.type())) {
        continue;
      }
      ApprovalTier implied = implied(obligation);
      if (implied.compareTo(tier) > 0) {
        tier = implied;
      }
      typedObligation |= obligation.type() == ObligationType.TYPED_CONFIRMATION;
    }
    if (tier == ApprovalTier.AUTOMATIC) {
      return Optional.empty();
    }
    boolean privileged = tier.compareTo(ApprovalTier.PRIVILEGED) >= 0;
    boolean money = effect.maxAmount().isPresent();
    boolean irreversible = effect.reversibility() != Reversibility.REVERSIBLE;
    List<ConfirmationField> typed = List.of();
    if (typedObligation || (privileged && (money || irreversible))) {
      typed =
          money
              ? List.of(ConfirmationField.TARGET, ConfirmationField.AMOUNT)
              : List.of(ConfirmationField.TARGET);
    }
    return Optional.of(
        new ApprovalRequirement(
            tier,
            tier == ApprovalTier.DUAL_CONTROL ? 2 : 1,
            tier == ApprovalTier.USER_CONFIRMATION,
            tier == ApprovalTier.USER_CONFIRMATION || tier == ApprovalTier.PRIVILEGED,
            privileged,
            privileged,
            typed));
  }

  /**
   * The tier an obligation implies. A dual-control or separation-of-duties obligation implies at
   * least its own tier whatever tier it was tagged with, so a mis-tagged obligation never weakens.
   */
  private static ApprovalTier implied(Obligation obligation) {
    ApprovalTier floor =
        switch (obligation.type()) {
          case DUAL_CONTROL -> ApprovalTier.DUAL_CONTROL;
          case SEPARATION_OF_DUTIES -> ApprovalTier.SEPARATION_OF_DUTIES;
          case TYPED_CONFIRMATION -> ApprovalTier.USER_CONFIRMATION;
          default -> ApprovalTier.AUTOMATIC;
        };
    return obligation.tier().compareTo(floor) >= 0 ? obligation.tier() : floor;
  }
}
