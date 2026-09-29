package dev.fuzegate.domain.approval;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.domain.approval.ApprovalRules.Approver;
import dev.fuzegate.domain.approval.ApprovalRules.Decision;
import dev.fuzegate.domain.approval.ApprovalRules.Tally;
import dev.fuzegate.domain.approval.ApprovalRules.Vote;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.Tuple;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint C1: roles, quorum and separation of duties for exact-action approval (AT-APPR-04,
 * AT-APPR-05, INV-06), against an oracle restated from ADR-0012 and the database vote trigger (V9
 * {@code check_approval_vote}) rather than from {@link ApprovalRules} itself.
 *
 * <p>Seeds are pinned; jqwik prints the shrunk minimal failing input with the seed on failure.
 */
@Tag("AT-APPR-04")
@Tag("AT-APPR-05")
@Tag("INV-06")
class ApprovalAuthorityPropertiesTest {

  private static final PrincipalId INITIATOR = new PrincipalId("user-initiator");
  private static final Set<ObligationType> APPROVAL_FORMS =
      EnumSet.of(
          ObligationType.EXACT_ACTION_APPROVAL,
          ObligationType.DUAL_CONTROL,
          ObligationType.TYPED_CONFIRMATION,
          ObligationType.SEPARATION_OF_DUTIES);

  /** The tier an obligation demands (ADR-0012: a form of approval never weakens below itself). */
  private static ApprovalTier demanded(Obligation o) {
    if (!APPROVAL_FORMS.contains(o.type())) {
      return ApprovalTier.AUTOMATIC;
    }
    ApprovalTier floor =
        switch (o.type()) {
          case DUAL_CONTROL -> ApprovalTier.DUAL_CONTROL;
          case SEPARATION_OF_DUTIES -> ApprovalTier.SEPARATION_OF_DUTIES;
          case TYPED_CONFIRMATION -> ApprovalTier.USER_CONFIRMATION;
          default -> ApprovalTier.AUTOMATIC;
        };
    return o.tier().compareTo(floor) >= 0 ? o.tier() : floor;
  }

  /** The requirement is exactly the oracle's, for any obligations and effect. */
  @Property(tries = 3_000, seed = "20260926101")
  void theRequirementIsTheStrongestDemandedTier(
      @ForAll("obligations") List<Obligation> obligations, @ForAll("effects") EffectEstimate e) {
    ApprovalTier tier = ApprovalTier.AUTOMATIC;
    for (Obligation o : obligations) {
      if (demanded(o).compareTo(tier) > 0) {
        tier = demanded(o);
      }
    }
    Optional<ApprovalRequirement> r = ApprovalRequirement.of(obligations, e);
    if (tier == ApprovalTier.AUTOMATIC) {
      assertThat(r).isEmpty();
      return;
    }
    assertThat(r).isPresent();
    ApprovalRequirement req = r.get();
    boolean privileged = tier.compareTo(ApprovalTier.PRIVILEGED) >= 0;
    assertThat(req.tier()).isEqualTo(tier);
    assertThat(req.approvalsRequired()).isEqualTo(tier == ApprovalTier.DUAL_CONTROL ? 2 : 1);
    assertThat(req.initiatorMustApprove()).isEqualTo(tier == ApprovalTier.USER_CONFIRMATION);
    assertThat(req.selfApprovalAllowed())
        .isEqualTo(tier == ApprovalTier.USER_CONFIRMATION || tier == ApprovalTier.PRIVILEGED);
    assertThat(req.approverRoleRequired()).isEqualTo(privileged);
    assertThat(req.mfaRequired()).isEqualTo(privileged);
    boolean money = e.maxAmount().isPresent();
    boolean typed =
        obligations.stream().anyMatch(o -> o.type() == ObligationType.TYPED_CONFIRMATION)
            || (privileged && (money || e.reversibility() != Reversibility.REVERSIBLE));
    List<ConfirmationField> expected =
        !typed
            ? List.of()
            : money
                ? List.of(ConfirmationField.TARGET, ConfirmationField.AMOUNT)
                : List.of(ConfirmationField.TARGET);
    assertThat(req.typedConfirmation()).isEqualTo(expected);
  }

  /** Adding obligations never lowers what an approval needs (monotone, AT-TASK-12). */
  @Property(tries = 2_000, seed = "20260926102")
  void moreObligationsNeverWeakenTheRequirement(
      @ForAll("obligations") List<Obligation> base,
      @ForAll("obligations") List<Obligation> extra,
      @ForAll("effects") EffectEstimate e) {
    List<Obligation> both = new ArrayList<>(base);
    both.addAll(extra);
    Optional<ApprovalRequirement> weaker = ApprovalRequirement.of(base, e);
    Optional<ApprovalRequirement> stronger = ApprovalRequirement.of(both, e);
    if (weaker.isEmpty()) {
      return;
    }
    assertThat(stronger).isPresent();
    ApprovalRequirement w = weaker.get();
    ApprovalRequirement s = stronger.get();
    assertThat(s.tier().compareTo(w.tier())).isGreaterThanOrEqualTo(0);
    assertThat(s.approvalsRequired()).isGreaterThanOrEqualTo(w.approvalsRequired());
    assertThat(!w.mfaRequired() || s.mfaRequired()).isTrue();
    assertThat(!w.approverRoleRequired() || s.approverRoleRequired()).isTrue();
    assertThat(s.typedConfirmation()).containsAll(w.typedConfirmation());
  }

  /**
   * One vote's admission equals the oracle restated from the database vote trigger: a deny from the
   * initiator, a role holder, or anyone when no role is required; an approval only from the
   * initiator for USER_CONFIRMATION, never from the initiator where self-approval is forbidden, and
   * only with the role and MFA where required; one vote per approver.
   */
  @Property(tries = 5_000, seed = "20260926103")
  void voteAdmissionIsTheTriggersRule(
      @ForAll("requirements") ApprovalRequirement r,
      @ForAll("approvers") Approver approver,
      @ForAll("votes") List<Vote> prior,
      @ForAll Decision decision) {
    Optional<ApprovalRejection> actual =
        ApprovalRules.admissible(r, INITIATOR, approver, prior, decision);
    boolean self = approver.principal().equals(INITIATOR);
    Optional<ApprovalRejection> expected;
    if (prior.stream().anyMatch(v -> v.approver().equals(approver.principal()))) {
      expected = Optional.of(ApprovalRejection.ALREADY_DECIDED);
    } else if (decision == Decision.DENY) {
      expected =
          self || approver.holdsApproverRole() || !r.approverRoleRequired()
              ? Optional.empty()
              : Optional.of(ApprovalRejection.APPROVER_ROLE_MISSING);
    } else if (r.initiatorMustApprove() && !self) {
      expected = Optional.of(ApprovalRejection.INITIATOR_CONFIRMATION_REQUIRED);
    } else if (self && !r.selfApprovalAllowed()) {
      expected = Optional.of(ApprovalRejection.SELF_APPROVAL_FORBIDDEN);
    } else if (r.approverRoleRequired() && !approver.holdsApproverRole()) {
      expected = Optional.of(ApprovalRejection.APPROVER_ROLE_MISSING);
    } else if (r.mfaRequired() && !approver.mfaVerified()) {
      expected = Optional.of(ApprovalRejection.MFA_REQUIRED);
    } else {
      expected = Optional.empty();
    }
    assertThat(actual).isEqualTo(expected);
  }

  /**
   * Whatever order and whoever tries, an APPROVED tally reached through admitted votes only has
   * enough distinct approvers, each holding the role and MFA where required, never the initiator
   * under separation of duties or dual control, only the initiator for a user confirmation, and no
   * deny among the votes (AT-APPR-04, AT-APPR-05).
   */
  @Property(tries = 3_000, seed = "20260926104")
  void anApprovedTallyAlwaysSatisfiesQuorumRolesMfaAndSeparation(
      @ForAll("requirements") ApprovalRequirement r,
      @ForAll("population") Map<String, Approver> people,
      @ForAll("attempts") List<Tuple.Tuple2<String, Decision>> attempts) {
    List<Vote> recorded = new ArrayList<>();
    for (Tuple.Tuple2<String, Decision> attempt : attempts) {
      Approver who = people.get(attempt.get1());
      if (ApprovalRules.tally(r, recorded) != Tally.PENDING) {
        break;
      }
      if (ApprovalRules.admissible(r, INITIATOR, who, recorded, attempt.get2()).isEmpty()) {
        recorded.add(new Vote(who.principal(), attempt.get2()));
      }
    }
    if (ApprovalRules.tally(r, recorded) != Tally.APPROVED) {
      return;
    }
    List<Approver> approvers =
        recorded.stream()
            .filter(v -> v.decision() == Decision.APPROVE)
            .map(v -> people.get(v.approver().value()))
            .toList();
    assertThat(recorded).noneMatch(v -> v.decision() == Decision.DENY);
    assertThat(approvers.stream().map(Approver::principal).distinct().count())
        .isGreaterThanOrEqualTo(r.approvalsRequired());
    if (r.tier() == ApprovalTier.DUAL_CONTROL) {
      assertThat(approvers.stream().map(Approver::principal).distinct().count()).isEqualTo(2);
    }
    for (Approver a : approvers) {
      boolean self = a.principal().equals(INITIATOR);
      if (!r.selfApprovalAllowed()) {
        assertThat(self).as("separation of duties").isFalse();
      }
      if (r.initiatorMustApprove()) {
        assertThat(self).as("user confirmation").isTrue();
      }
      if (r.approverRoleRequired()) {
        assertThat(a.holdsApproverRole()).isTrue();
      }
      if (r.mfaRequired()) {
        assertThat(a.mfaVerified()).isTrue();
      }
    }
  }

  /** Separation of duties and dual control: the initiator's approval is never admitted. */
  @Property(tries = 500, seed = "20260926105")
  void theInitiatorNeverApprovesUnderSeparationOfDuties(
      @ForAll boolean role, @ForAll boolean mfa, @ForAll("votes") List<Vote> prior) {
    for (ApprovalTier tier :
        List.of(ApprovalTier.SEPARATION_OF_DUTIES, ApprovalTier.DUAL_CONTROL)) {
      ApprovalRequirement r =
          ApprovalRequirement.of(
                  List.of(
                      new Obligation(
                          tier == ApprovalTier.DUAL_CONTROL
                              ? ObligationType.DUAL_CONTROL
                              : ObligationType.SEPARATION_OF_DUTIES,
                          tier)),
                  new EffectEstimate(
                      Optional.of(new Money(100, "USD")),
                      1,
                      1,
                      0,
                      Reversibility.IRREVERSIBLE,
                      true))
              .orElseThrow();
      List<Vote> others = prior.stream().filter(v -> !v.approver().equals(INITIATOR)).toList();
      assertThat(
              ApprovalRules.admissible(
                  r, INITIATOR, new Approver(INITIATOR, role, mfa), others, Decision.APPROVE))
          .as(tier.name())
          .contains(ApprovalRejection.SELF_APPROVAL_FORBIDDEN);
    }
  }

  @Provide
  Arbitrary<List<Obligation>> obligations() {
    return Combinators.combine(
            Arbitraries.of(ObligationType.class), Arbitraries.of(ApprovalTier.class))
        .as(Obligation::new)
        .list()
        .ofMaxSize(4);
  }

  @Provide
  Arbitrary<EffectEstimate> effects() {
    return Combinators.combine(
            Arbitraries.longs().between(1, 1_000_000).optional(0.6),
            Arbitraries.of(Reversibility.class),
            Arbitraries.of(true, false))
        .as(
            (amount, reversibility, durable) ->
                new EffectEstimate(
                    amount.map(m -> new Money(m, "USD")), 1, 1, 0, reversibility, durable));
  }

  @Provide
  Arbitrary<ApprovalRequirement> requirements() {
    return Combinators.combine(obligations(), effects())
        .as(ApprovalRequirement::of)
        .filter(Optional::isPresent)
        .map(Optional::get);
  }

  private static final List<String> NAMES = List.of("user-initiator", "user-a", "user-b", "user-c");

  @Provide
  Arbitrary<Approver> approvers() {
    return Combinators.combine(
            Arbitraries.of(NAMES).map(PrincipalId::new),
            Arbitraries.of(true, false),
            Arbitraries.of(true, false))
        .as(Approver::new);
  }

  @Provide
  Arbitrary<List<Vote>> votes() {
    return Combinators.combine(
            Arbitraries.of(NAMES).map(PrincipalId::new),
            Arbitraries.frequency(Tuple.of(4, Decision.APPROVE), Tuple.of(1, Decision.DENY)))
        .as(Vote::new)
        .list()
        .ofMaxSize(3);
  }

  /** Each person has fixed trusted attributes (role, MFA) for the whole voting sequence. */
  @Provide
  Arbitrary<Map<String, Approver>> population() {
    Arbitrary<Boolean> flag = Arbitraries.of(true, false);
    return Combinators.combine(flag.list().ofSize(4), flag.list().ofSize(4))
        .as(
            (roles, mfas) -> {
              Map<String, Approver> out = new java.util.HashMap<>();
              for (int i = 0; i < NAMES.size(); i++) {
                out.put(
                    NAMES.get(i),
                    new Approver(new PrincipalId(NAMES.get(i)), roles.get(i), mfas.get(i)));
              }
              return Map.copyOf(out);
            });
  }

  @Provide
  Arbitrary<List<Tuple.Tuple2<String, Decision>>> attempts() {
    return Combinators.combine(
            Arbitraries.of(NAMES),
            Arbitraries.frequency(Tuple.of(9, Decision.APPROVE), Tuple.of(1, Decision.DENY)))
        .as(Tuple::of)
        .list()
        .ofMaxSize(8);
  }
}
