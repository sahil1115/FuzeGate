package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.PolicyRef;
import java.util.List;
import java.util.regex.Pattern;

/**
 * The trusted policy decision an approval request is opened for, reduced to what the approval
 * service records and shows: outcome, stable reason code, composed obligations, the bundle and
 * revision, the determining policy ids and the trusted risk level and revision. Only a
 * REQUIRE_APPROVAL outcome can open an approval: a hard denial offers no override (AT-APPR-08).
 *
 * @param outcome decision outcome
 * @param reasonCode stable internal reason code
 * @param obligations composed obligations
 * @param policy policy bundle and revision
 * @param determiningPolicies Cedar policy ids that determined the answer (bounded)
 * @param riskLevel trusted aggregated risk level (NONE, ELEVATED, HIGH)
 * @param riskRevision trusted risk-signal revision
 */
public record DecisionFacts(
    DecisionOutcome outcome,
    String reasonCode,
    List<Obligation> obligations,
    PolicyRef policy,
    List<String> determiningPolicies,
    String riskLevel,
    long riskRevision) {

  private static final Pattern CODE = Pattern.compile("[A-Z][A-Z0-9_]{1,63}");
  private static final Pattern POLICY_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

  public DecisionFacts {
    Checks.present(outcome, "outcome");
    Checks.rule(reasonCode != null && CODE.matcher(reasonCode).matches(), "reason", "format");
    obligations = List.copyOf(obligations);
    Checks.present(policy, "policy");
    determiningPolicies = determiningPolicies.stream().sorted().distinct().toList();
    Checks.rule(determiningPolicies.size() <= 16, "determining_policies", "at most 16");
    for (String id : determiningPolicies) {
      Checks.rule(POLICY_ID.matcher(id).matches(), "determining_policies", "format");
    }
    Checks.rule(
        riskLevel != null && List.of("NONE", "ELEVATED", "HIGH").contains(riskLevel),
        "risk_level",
        "a blocked risk never reaches approval");
    Checks.range(riskRevision, 0, Long.MAX_VALUE, "risk_revision");
  }
}
