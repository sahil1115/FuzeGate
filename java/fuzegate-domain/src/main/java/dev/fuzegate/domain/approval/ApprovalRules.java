package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.schema.WireEnum;
import java.util.List;
import java.util.Optional;

/**
 * Who may vote on an exact-action approval and when it is decided (AT-APPR-04, AT-APPR-05). The
 * database repeats these rules in a trigger on approval votes; this class is the primary check.
 *
 * <ul>
 *   <li>An approver votes once.
 *   <li>USER_CONFIRMATION: only the initiating principal may approve.
 *   <li>SEPARATION_OF_DUTIES and DUAL_CONTROL: the initiating principal may never approve.
 *   <li>PRIVILEGED and above: the approver holds the operation's approver role in the tenant, and
 *       presents verified MFA with a fresh authentication.
 *   <li>A deny is always accepted from the initiator or a role holder, and any deny is final.
 *   <li>Approval needs {@link ApprovalRequirement#approvalsRequired()} distinct approvers.
 * </ul>
 *
 * Nothing here depends on how long a request has waited or how many are queued: a growing queue
 * never approves anything (AT-APPR-08).
 */
public final class ApprovalRules {

  /** A vote. */
  public enum Decision implements WireEnum {
    APPROVE,
    DENY
  }

  /** Tally state. */
  public enum Tally {
    PENDING,
    APPROVED,
    DENIED
  }

  /**
   * One recorded vote.
   *
   * @param approver approver
   * @param decision decision
   */
  public record Vote(PrincipalId approver, Decision decision) {}

  /**
   * Trusted facts about one approver, established by the control service.
   *
   * @param principal the approver's principal in the request's tenant
   * @param holdsApproverRole whether the principal holds the operation's approver role
   * @param mfaVerified whether the presented authentication carries accepted MFA
   */
  public record Approver(PrincipalId principal, boolean holdsApproverRole, boolean mfaVerified) {}

  private ApprovalRules() {}

  /** Whether this vote may be recorded; empty when it may. */
  public static Optional<ApprovalRejection> admissible(
      ApprovalRequirement requirement,
      PrincipalId initiator,
      Approver approver,
      List<Vote> prior,
      Decision decision) {
    if (prior.stream().anyMatch(v -> v.approver().equals(approver.principal()))) {
      return Optional.of(ApprovalRejection.ALREADY_DECIDED);
    }
    boolean self = approver.principal().equals(initiator);
    if (decision == Decision.DENY) {
      return self || approver.holdsApproverRole() || !requirement.approverRoleRequired()
          ? Optional.empty()
          : Optional.of(ApprovalRejection.APPROVER_ROLE_MISSING);
    }
    if (requirement.initiatorMustApprove() && !self) {
      return Optional.of(ApprovalRejection.INITIATOR_CONFIRMATION_REQUIRED);
    }
    if (self && !requirement.selfApprovalAllowed()) {
      return Optional.of(ApprovalRejection.SELF_APPROVAL_FORBIDDEN);
    }
    if (requirement.approverRoleRequired() && !approver.holdsApproverRole()) {
      return Optional.of(ApprovalRejection.APPROVER_ROLE_MISSING);
    }
    if (requirement.mfaRequired() && !approver.mfaVerified()) {
      return Optional.of(ApprovalRejection.MFA_REQUIRED);
    }
    return Optional.empty();
  }

  /** The state of a request after these votes. */
  public static Tally tally(ApprovalRequirement requirement, List<Vote> votes) {
    if (votes.stream().anyMatch(v -> v.decision() == Decision.DENY)) {
      return Tally.DENIED;
    }
    long approvals =
        votes.stream()
            .filter(v -> v.decision() == Decision.APPROVE)
            .map(Vote::approver)
            .distinct()
            .count();
    return approvals >= requirement.approvalsRequired() ? Tally.APPROVED : Tally.PENDING;
  }
}
