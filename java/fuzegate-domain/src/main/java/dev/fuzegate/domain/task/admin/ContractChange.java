package dev.fuzegate.domain.task.admin;

import dev.fuzegate.contracts.task.DestinationRules.DataClassRule;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;

/**
 * Classifies a contract amendment (ADR-0006 item 4). Every dimension is compared on its own; a
 * change that widens any dimension is an EXPANSION (reviewed, delayed activation), otherwise it is
 * a NARROWING (applied immediately). The comparison is conservative: a changed resource entry, a
 * changed completion condition or a changed template counts as widening even where a finer analysis
 * could show it is not. Only the objective, which is descriptive and never authority, changes
 * nothing.
 *
 * @param changeClass NARROWING or EXPANSION
 * @param widened dimensions that widened (empty for a narrowing)
 * @param narrowed dimensions that narrowed
 */
public record ContractChange(ChangeClass changeClass, List<String> widened, List<String> narrowed) {

  /** Change classes. */
  public enum ChangeClass {
    NARROWING,
    EXPANSION
  }

  public ContractChange {
    widened = List.copyOf(widened);
    narrowed = List.copyOf(narrowed);
  }

  /**
   * Classifies {@code next} against {@code current}. Identity, tenant, principal and lineage may
   * not change at all: an amendment is never a different task.
   */
  public static ContractChange classify(TaskContract current, TaskContract next) {
    if (!current.taskId().equals(next.taskId())
        || !current.tenant().equals(next.tenant())
        || !current.initiatingPrincipal().equals(next.initiatingPrincipal())
        || !current.lineage().equals(next.lineage())) {
      throw new IllegalArgumentException("an amendment cannot change task identity or lineage");
    }
    List<String> widened = new ArrayList<>();
    List<String> narrowed = new ArrayList<>();
    subset("workloads", next.workloads(), current.workloads(), widened, narrowed);
    if (next.environment() != current.environment()) {
      widened.add("environment");
    }
    subset(
        "allowed_operations",
        next.allowedOperations(),
        current.allowedOperations(),
        widened,
        narrowed);
    // More prohibitions narrow; fewer widen.
    subset(
        "prohibited_operations",
        current.prohibitedOperations(),
        next.prohibitedOperations(),
        widened,
        narrowed);
    subset("resources", next.resources(), current.resources(), widened, narrowed);
    subset(
        "destinations",
        next.destinations().allowedDestinationClasses(),
        current.destinations().allowedDestinationClasses(),
        widened,
        narrowed);
    if (!dataRulesWithin(next, current)) {
      widened.add("data_class_rules");
    } else if (!next.destinations()
        .dataClassRules()
        .equals(current.destinations().dataClassRules())) {
      narrowed.add("data_class_rules");
    }
    List<String> ceilingWidened = Ceilings.violations(next.ceilings(), current.ceilings());
    ceilingWidened.forEach(field -> widened.add("ceilings." + field));
    if (ceilingWidened.isEmpty() && !next.ceilings().equals(current.ceilings())) {
      narrowed.add("ceilings");
    }
    if (!obligationsKept(current.approvalObligations(), next.approvalObligations())) {
      widened.add("approval_obligations");
    } else if (!next.approvalObligations().equals(current.approvalObligations())) {
      narrowed.add("approval_obligations");
    }
    if (next.validity().notBefore().isBefore(current.validity().notBefore())
        || next.validity().expiresAt().isAfter(current.validity().expiresAt())) {
      widened.add("validity");
    } else if (!next.validity().equals(current.validity())) {
      narrowed.add("validity");
    }
    if (!next.completionConditions().equals(current.completionConditions())) {
      widened.add("completion_conditions");
    }
    if (!next.provenance().template().equals(current.provenance().template())
        || next.provenance().templateVersion() != current.provenance().templateVersion()
        || !next.provenance().templateDigest().equals(current.provenance().templateDigest())) {
      widened.add("template");
    }
    return new ContractChange(
        widened.isEmpty() ? ChangeClass.NARROWING : ChangeClass.EXPANSION, widened, narrowed);
  }

  private static <T> void subset(
      String dimension,
      List<T> next,
      List<T> current,
      List<String> widened,
      List<String> narrowed) {
    if (!new HashSet<>(current).containsAll(next)) {
      widened.add(dimension);
    } else if (next.size() < current.size()) {
      narrowed.add(dimension);
    }
  }

  /** Every next data-class rule releases at most what the current rule for that class does. */
  private static boolean dataRulesWithin(TaskContract next, TaskContract current) {
    for (DataClassRule rule : next.destinations().dataClassRules()) {
      Optional<DataClassRule> existing =
          current.destinations().dataClassRules().stream()
              .filter(r -> r.dataClass() == rule.dataClass())
              .findFirst();
      if (existing.isEmpty()
          || !existing
              .get()
              .allowedDestinationClasses()
              .containsAll(rule.allowedDestinationClasses())) {
        return false;
      }
    }
    return true;
  }

  /**
   * Every current obligation is kept at least as strong (same tier or stronger, same threshold).
   */
  private static boolean obligationsKept(
      List<ApprovalObligation> current, List<ApprovalObligation> next) {
    for (ApprovalObligation have : current) {
      boolean kept =
          next.stream()
              .anyMatch(
                  o ->
                      o.operation() == have.operation()
                          && o.obligation() == have.obligation()
                          && o.tier().compareTo(have.tier()) >= 0
                          && thresholdNotHigher(o, have));
      if (!kept) {
        return false;
      }
    }
    return true;
  }

  private static boolean thresholdNotHigher(ApprovalObligation next, ApprovalObligation current) {
    if (next.threshold().isEmpty()) {
      return true;
    }
    return current.threshold().isPresent()
        && next.threshold().get().currency().equals(current.threshold().get().currency())
        && next.threshold().get().minorUnits() <= current.threshold().get().minorUnits();
  }
}
