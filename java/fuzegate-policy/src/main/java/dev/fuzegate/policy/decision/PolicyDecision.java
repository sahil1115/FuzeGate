package dev.fuzegate.policy.decision;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.PolicyRef;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The decision point's answer. Internal only: agents receive {@link
 * PolicyReason#agentFacingCode()}, never the policies, obligations or reason detail.
 *
 * @param outcome ALLOW, REQUIRE_APPROVAL or DENY
 * @param reason stable internal reason
 * @param obligations composed obligations (empty for DENY)
 * @param policy bundle digest and revision, when a bundle was consulted
 * @param determiningPolicies Cedar policy ids that determined the answer (bounded)
 */
public record PolicyDecision(
    DecisionOutcome outcome,
    PolicyReason reason,
    List<Obligation> obligations,
    Optional<PolicyRef> policy,
    Set<String> determiningPolicies) {

  public PolicyDecision {
    obligations = List.copyOf(obligations);
    determiningPolicies = Set.copyOf(determiningPolicies);
    if (outcome == DecisionOutcome.DENY
        && (!obligations.isEmpty() || reason == PolicyReason.POLICY_ALLOWED)) {
      throw new IllegalArgumentException("a denial carries a deny reason and no obligations");
    }
    if (outcome != DecisionOutcome.DENY && reason != PolicyReason.POLICY_ALLOWED) {
      throw new IllegalArgumentException("only POLICY_ALLOWED permits");
    }
  }

  public static PolicyDecision deny(PolicyReason reason) {
    return new PolicyDecision(DecisionOutcome.DENY, reason, List.of(), Optional.empty(), Set.of());
  }

  public static PolicyDecision deny(PolicyReason reason, PolicyRef policy, Set<String> policies) {
    return new PolicyDecision(
        DecisionOutcome.DENY, reason, List.of(), Optional.of(policy), policies);
  }

  public boolean denied() {
    return outcome == DecisionOutcome.DENY;
  }

  /** True only for an unconditional ALLOW: no obligation of any kind attached. */
  public boolean allowedWithoutObligations() {
    return outcome == DecisionOutcome.ALLOW && obligations.isEmpty();
  }
}
