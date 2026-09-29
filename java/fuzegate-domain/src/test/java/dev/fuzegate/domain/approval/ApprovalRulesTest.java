package dev.fuzegate.domain.approval;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.domain.approval.ApprovalRules.Approver;
import dev.fuzegate.domain.approval.ApprovalRules.Decision;
import dev.fuzegate.domain.approval.ApprovalRules.Tally;
import dev.fuzegate.domain.approval.ApprovalRules.Vote;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Vote admission and tally (AT-APPR-04, AT-APPR-05, AT-APPR-08). */
class ApprovalRulesTest {

  private static final PrincipalId INITIATOR = new PrincipalId("user-initiator");
  private static final PrincipalId ALICE = new PrincipalId("user-alice");
  private static final PrincipalId BOB = new PrincipalId("user-bob");

  private static final ApprovalRequirement PRIVILEGED =
      new ApprovalRequirement(ApprovalTier.PRIVILEGED, 1, false, true, true, true, List.of());
  private static final ApprovalRequirement SOD =
      new ApprovalRequirement(
          ApprovalTier.SEPARATION_OF_DUTIES, 1, false, false, true, true, List.of());
  private static final ApprovalRequirement DUAL =
      new ApprovalRequirement(ApprovalTier.DUAL_CONTROL, 2, false, false, true, true, List.of());
  private static final ApprovalRequirement USER =
      new ApprovalRequirement(
          ApprovalTier.USER_CONFIRMATION, 1, true, true, false, false, List.of());

  private static Approver approver(PrincipalId p) {
    return new Approver(p, true, true);
  }

  @Test
  @Tag("AT-APPR-04")
  void selfApprovalIsRefusedUnderSeparationOfDutiesAndDualControl() {
    for (ApprovalRequirement r : List.of(SOD, DUAL)) {
      assertThat(
              ApprovalRules.admissible(
                  r, INITIATOR, approver(INITIATOR), List.of(), Decision.APPROVE))
          .contains(ApprovalRejection.SELF_APPROVAL_FORBIDDEN);
    }
    assertThat(
            ApprovalRules.admissible(
                PRIVILEGED, INITIATOR, approver(INITIATOR), List.of(), Decision.APPROVE))
        .isEmpty();
  }

  @Test
  @Tag("AT-APPR-04")
  void anApproverWithoutTheRoleIsRefused() {
    assertThat(
            ApprovalRules.admissible(
                PRIVILEGED,
                INITIATOR,
                new Approver(ALICE, false, true),
                List.of(),
                Decision.APPROVE))
        .contains(ApprovalRejection.APPROVER_ROLE_MISSING);
    assertThat(
            ApprovalRules.admissible(
                PRIVILEGED, INITIATOR, new Approver(ALICE, false, true), List.of(), Decision.DENY))
        .contains(ApprovalRejection.APPROVER_ROLE_MISSING);
  }

  @Test
  @Tag("AT-APPR-07")
  void privilegedApprovalWithoutMfaIsRefused() {
    assertThat(
            ApprovalRules.admissible(
                PRIVILEGED,
                INITIATOR,
                new Approver(ALICE, true, false),
                List.of(),
                Decision.APPROVE))
        .contains(ApprovalRejection.MFA_REQUIRED);
  }

  @Test
  void userConfirmationAcceptsOnlyTheInitiator() {
    assertThat(
            ApprovalRules.admissible(
                USER, INITIATOR, new Approver(ALICE, true, true), List.of(), Decision.APPROVE))
        .contains(ApprovalRejection.INITIATOR_CONFIRMATION_REQUIRED);
    assertThat(
            ApprovalRules.admissible(
                USER,
                INITIATOR,
                new Approver(INITIATOR, false, false),
                List.of(),
                Decision.APPROVE))
        .isEmpty();
  }

  @Test
  @Tag("AT-APPR-05")
  void dualControlNeedsTwoDistinctApproversAndOneCannotVoteTwice() {
    List<Vote> votes = new ArrayList<>();
    votes.add(new Vote(ALICE, Decision.APPROVE));
    assertThat(ApprovalRules.tally(DUAL, votes)).isEqualTo(Tally.PENDING);
    assertThat(ApprovalRules.admissible(DUAL, INITIATOR, approver(ALICE), votes, Decision.APPROVE))
        .contains(ApprovalRejection.ALREADY_DECIDED);
    votes.add(new Vote(ALICE, Decision.APPROVE));
    assertThat(ApprovalRules.tally(DUAL, votes))
        .as("a repeated vote never counts twice")
        .isEqualTo(Tally.PENDING);
    votes.add(new Vote(BOB, Decision.APPROVE));
    assertThat(ApprovalRules.tally(DUAL, votes)).isEqualTo(Tally.APPROVED);
  }

  @Test
  @Tag("AT-APPR-08")
  void anyDenyIsFinalWhateverFollows() {
    List<Vote> votes =
        List.of(
            new Vote(ALICE, Decision.DENY),
            new Vote(BOB, Decision.APPROVE),
            new Vote(new PrincipalId("user-carol"), Decision.APPROVE));
    assertThat(ApprovalRules.tally(DUAL, votes)).isEqualTo(Tally.DENIED);
  }

  @Test
  void theInitiatorMayAlwaysDenyTheirOwnRequest() {
    assertThat(
            ApprovalRules.admissible(
                DUAL, INITIATOR, new Approver(INITIATOR, false, false), List.of(), Decision.DENY))
        .isEmpty();
  }

  @Test
  void admissionIgnoresNothingAboutTheRequirementItself() {
    // Deny by a role holder is always admissible; approval by a non-holder never is.
    for (ApprovalRequirement r : List.of(PRIVILEGED, SOD, DUAL)) {
      assertThat(
              ApprovalRules.admissible(
                  r, INITIATOR, new Approver(ALICE, true, false), List.of(), Decision.DENY))
          .isEqualTo(Optional.empty());
      assertThat(
              ApprovalRules.admissible(
                  r, INITIATOR, new Approver(ALICE, false, true), List.of(), Decision.APPROVE))
          .isPresent();
    }
  }
}
