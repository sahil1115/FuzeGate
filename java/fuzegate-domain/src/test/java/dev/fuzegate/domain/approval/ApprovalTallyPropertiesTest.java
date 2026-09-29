package dev.fuzegate.domain.approval;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.domain.approval.ApprovalRules.Decision;
import dev.fuzegate.domain.approval.ApprovalRules.Tally;
import dev.fuzegate.domain.approval.ApprovalRules.Vote;
import java.util.List;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.Tuple;
import org.junit.jupiter.api.Tag;

/** Phase 7 (AT-APPR-08): no vote set short of the required distinct approvals approves. */
@Tag("AT-APPR-08")
@Tag("AT-APPR-05")
class ApprovalTallyPropertiesTest {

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

  /**
   * AT-APPR-08: a tally is a function of the votes alone. However many requests are queued and
   * however long they waited, no vote set without the required distinct approvals approves.
   */
  @Property(tries = 500, seed = "20260925701")
  void nothingButEnoughDistinctApprovalsWithoutADenyApproves(
      @ForAll("votes") List<Vote> votes, @ForAll("requirements") ApprovalRequirement r) {
    long distinct =
        votes.stream()
            .filter(v -> v.decision() == Decision.APPROVE)
            .map(Vote::approver)
            .distinct()
            .count();
    boolean denied = votes.stream().anyMatch(v -> v.decision() == Decision.DENY);
    Tally tally = ApprovalRules.tally(r, votes);
    assertThat(tally == Tally.APPROVED).isEqualTo(!denied && distinct >= r.approvalsRequired());
  }

  @Provide
  Arbitrary<List<Vote>> votes() {
    Arbitrary<PrincipalId> who =
        Arbitraries.of("user-a", "user-b", "user-c", "user-initiator").map(PrincipalId::new);
    Arbitrary<Decision> what =
        Arbitraries.frequency(Tuple.of(9, Decision.APPROVE), Tuple.of(1, Decision.DENY));
    return Combinators.combine(who, what).as(Vote::new).list().ofMaxSize(6);
  }

  @Provide
  Arbitrary<ApprovalRequirement> requirements() {
    return Arbitraries.of(PRIVILEGED, SOD, DUAL, USER);
  }
}
