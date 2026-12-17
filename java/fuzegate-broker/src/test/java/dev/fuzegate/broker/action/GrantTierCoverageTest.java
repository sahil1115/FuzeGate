package dev.fuzegate.broker.action;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Reversibility;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Plan PHASE 8 (FG-017): a grant must be at least as strong as the fresh decision requires. */
@Tag("AT-PLAN-08")
class GrantTierCoverageTest {

  private static final EffectEstimate EFFECT =
      new EffectEstimate(Optional.empty(), 1, 0, 0, Reversibility.REVERSIBLE, false);

  private static List<Obligation> exact(ApprovalTier tier) {
    return List.of(new Obligation(ObligationType.EXACT_ACTION_APPROVAL, tier));
  }

  @Test
  void aSingleApproverGrantDoesNotCoverADualControlDecision() {
    assertThat(
            RefundTransaction.grantTierCovers(
                ApprovalTier.PRIVILEGED, exact(ApprovalTier.DUAL_CONTROL), EFFECT))
        .isFalse();
  }

  @Test
  void anEqualOrStrongerGrantCoversTheDecision() {
    assertThat(
            RefundTransaction.grantTierCovers(
                ApprovalTier.PRIVILEGED, exact(ApprovalTier.PRIVILEGED), EFFECT))
        .isTrue();
    assertThat(
            RefundTransaction.grantTierCovers(
                ApprovalTier.DUAL_CONTROL, exact(ApprovalTier.PRIVILEGED), EFFECT))
        .isTrue();
  }

  @Test
  void noApprovalObligationIsNotCovered() {
    assertThat(RefundTransaction.grantTierCovers(ApprovalTier.PRIVILEGED, List.of(), EFFECT))
        .isFalse();
  }
}
