package dev.fuzegate.domain.task.admin;

import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Checks a contract against its reviewed template (AT-TASK-20). A contract outside the template's
 * bounds is never activated, by anyone; a trusted workflow may activate only a contract inside the
 * narrower automation bounds as well.
 */
public final class TemplateBounds {

  private TemplateBounds() {}

  /** Every bound the contract breaks; empty when it lies within the template. */
  public static List<String> violations(TaskContract contract, TaskTemplate template) {
    List<String> out = new ArrayList<>();
    if (!contract.provenance().template().equals(template.id())
        || contract.provenance().templateVersion() != template.version()
        || !contract.provenance().templateDigest().equals(template.digest())) {
      out.add("provenance");
    }
    if (!contract.tenant().equals(template.tenant())) {
      out.add("tenant");
    }
    if (!template.environments().contains(contract.environment())) {
      out.add("environment");
    }
    if (!template.allowedOperations().containsAll(contract.allowedOperations())) {
      out.add("allowed_operations");
    }
    for (ResourceScope scope : contract.resources()) {
      if (!template.resourceKinds().contains(scope.kind())) {
        out.add("resource_kinds");
        break;
      }
    }
    if (contract.resources().size() > template.maxResources()) {
      out.add("max_resources");
    }
    Ceilings.violations(contract.ceilings(), template.maxCeilings())
        .forEach(field -> out.add("ceilings." + field));
    if (span(contract) > template.maxValiditySeconds()) {
      out.add("validity");
    }
    for (ApprovalObligation required : template.requiredObligations()) {
      if (contract.allowedOperations().contains(required.operation())
          && contract.approvalObligations().stream().noneMatch(o -> covers(o, required))) {
        out.add("approval_obligations");
        break;
      }
    }
    return List.copyOf(out);
  }

  /** Whether a trusted workflow may activate this contract without a human (TINV-10). */
  public static boolean withinAutomation(TaskContract contract, TaskTemplate template) {
    TaskTemplate.Automation automation = template.automation();
    return automation.enabled()
        && violations(contract, template).isEmpty()
        && automation.operations().containsAll(contract.allowedOperations())
        && automation.environments().contains(contract.environment())
        && contract.resources().size() <= automation.maxResources()
        && Ceilings.violations(contract.ceilings(), automation.maxCeilings()).isEmpty()
        && span(contract) <= automation.maxValiditySeconds();
  }

  private static long span(TaskContract contract) {
    return Duration.between(contract.validity().notBefore(), contract.validity().expiresAt())
        .toSeconds();
  }

  /** A contract obligation at least as strong as the required one (same operation and type). */
  private static boolean covers(ApprovalObligation have, ApprovalObligation required) {
    if (have.operation() != required.operation() || have.obligation() != required.obligation()) {
      return false;
    }
    if (have.tier().compareTo(required.tier()) < 0) {
      return false;
    }
    if (required.threshold().isEmpty()) {
      return have.threshold().isEmpty();
    }
    return have.threshold().isEmpty()
        || (have.threshold().get().currency().equals(required.threshold().get().currency())
            && have.threshold().get().minorUnits() <= required.threshold().get().minorUnits());
  }
}
