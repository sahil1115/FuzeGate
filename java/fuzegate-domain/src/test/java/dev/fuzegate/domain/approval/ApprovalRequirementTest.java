package dev.fuzegate.domain.approval;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Reversibility;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The approval requirement comes only from composed obligations and the trusted effect (INV-06):
 * tiers, approver counts, separation of duties, MFA and typed confirmation.
 */
class ApprovalRequirementTest {

  private static final EffectEstimate REFUND =
      new EffectEstimate(
          Optional.of(new Money(2_500, "USD")), 1, 1, 0, Reversibility.IRREVERSIBLE, true);
  private static final EffectEstimate REVERSIBLE_READ =
      new EffectEstimate(Optional.empty(), 1, 0, 0, Reversibility.REVERSIBLE, false);

  @Test
  @Tag("AT-APPR-05")
  void privilegedRefundNeedsOneMfaApproverWithRoleAndTypedTargetAndAmount() {
    ApprovalRequirement r =
        ApprovalRequirement.of(List.of(ApprovalFixture.PRIVILEGED), REFUND).orElseThrow();
    assertThat(r.tier()).isEqualTo(ApprovalTier.PRIVILEGED);
    assertThat(r.approvalsRequired()).isEqualTo(1);
    assertThat(r.approverRoleRequired()).isTrue();
    assertThat(r.mfaRequired()).isTrue();
    assertThat(r.selfApprovalAllowed()).isTrue();
    assertThat(r.typedConfirmation())
        .containsExactly(ConfirmationField.TARGET, ConfirmationField.AMOUNT);
  }

  @Test
  @Tag("AT-APPR-05")
  void dualControlNeedsTwoDistinctApproversNeitherTheInitiator() {
    ApprovalRequirement r =
        ApprovalRequirement.of(List.of(ApprovalFixture.PRIVILEGED, ApprovalFixture.DUAL), REFUND)
            .orElseThrow();
    assertThat(r.tier()).isEqualTo(ApprovalTier.DUAL_CONTROL);
    assertThat(r.approvalsRequired()).isEqualTo(2);
    assertThat(r.selfApprovalAllowed()).isFalse();
  }

  @Test
  @Tag("AT-APPR-04")
  void separationOfDutiesForbidsSelfApproval() {
    ApprovalRequirement r =
        ApprovalRequirement.of(
                List.of(
                    new Obligation(
                        ObligationType.SEPARATION_OF_DUTIES, ApprovalTier.SEPARATION_OF_DUTIES)),
                REFUND)
            .orElseThrow();
    assertThat(r.selfApprovalAllowed()).isFalse();
    assertThat(r.approvalsRequired()).isEqualTo(1);
  }

  @Test
  void aMisTaggedDualControlObligationNeverWeakens() {
    ApprovalRequirement r =
        ApprovalRequirement.of(
                List.of(new Obligation(ObligationType.DUAL_CONTROL, ApprovalTier.AUTOMATIC)),
                REFUND)
            .orElseThrow();
    assertThat(r.tier()).isEqualTo(ApprovalTier.DUAL_CONTROL);
    assertThat(r.approvalsRequired()).isEqualTo(2);
  }

  @Test
  void userConfirmationIsTheInitiatorOnlyAndNeedsNoTypedFieldsForAReversibleRead() {
    ApprovalRequirement r =
        ApprovalRequirement.of(
                List.of(
                    new Obligation(
                        ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.USER_CONFIRMATION)),
                REVERSIBLE_READ)
            .orElseThrow();
    assertThat(r.initiatorMustApprove()).isTrue();
    assertThat(r.approverRoleRequired()).isFalse();
    assertThat(r.typedConfirmation()).isEmpty();
  }

  @Test
  void automaticOrNonApprovalObligationsNeedNoApproval() {
    assertThat(ApprovalRequirement.of(List.of(), REFUND)).isEmpty();
    assertThat(
            ApprovalRequirement.of(
                List.of(
                    new Obligation(ObligationType.OUTPUT_BUFFERING, ApprovalTier.AUTOMATIC),
                    new Obligation(ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.AUTOMATIC)),
                REFUND))
        .isEmpty();
  }

  @Test
  @Tag("AT-APPR-05")
  void aTypedConfirmationObligationAddsTypedFieldsEvenForAReversibleEffect() {
    ApprovalRequirement r =
        ApprovalRequirement.of(
                List.of(new Obligation(ObligationType.TYPED_CONFIRMATION, ApprovalTier.PRIVILEGED)),
                REVERSIBLE_READ)
            .orElseThrow();
    assertThat(r.typedConfirmation()).containsExactly(ConfirmationField.TARGET);
  }
}
