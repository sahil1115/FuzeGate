package dev.fuzegate.policy.bundle;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Classifies a bundle change relative to the active bundle, conservatively and without trusting any
 * declaration by the signer. A change is NARROWING only when it provably cannot widen authority:
 *
 * <ul>
 *   <li>same tenant, environment and schema;
 *   <li>every active policy is still present with identical text and effect;
 *   <li>every added policy is a FORBID (its declared effect is verified by the evaluator against
 *       Cedar's parse before activation);
 *   <li>every active obligation rule is still present unchanged, and no added rule is a base rule
 *       for an operation that had none (a missing base rule denies; other added rules only add
 *       obligations, and the strongest obligation always applies);
 *   <li>validity does not end later.
 * </ul>
 *
 * Anything else, including the first bundle for a tenant and environment, is EXPANSION: it needs an
 * independent reviewer signature and the configured activation delay.
 */
public final class ChangeClassifier {

  /** Change classes. */
  public enum ChangeClass {
    NARROWING,
    EXPANSION;
  }

  private ChangeClassifier() {}

  public static ChangeClass classify(PolicyBundle active, PolicyBundle candidate) {
    if (!active.tenant().equals(candidate.tenant())
        || active.environment() != candidate.environment()
        || !active.schemaDigest().equals(candidate.schemaDigest())
        || candidate.expiresAt().isAfter(active.expiresAt())) {
      return ChangeClass.EXPANSION;
    }
    Map<String, BundlePolicy> next = new HashMap<>();
    candidate.policies().forEach(p -> next.put(p.id(), p));
    for (BundlePolicy existing : active.policies()) {
      if (!existing.equals(next.remove(existing.id()))) {
        return ChangeClass.EXPANSION;
      }
    }
    for (BundlePolicy added : next.values()) {
      if (added.effect() != PolicyEffect.FORBID) {
        return ChangeClass.EXPANSION;
      }
    }
    Set<ObligationRule> rules = new HashSet<>(candidate.obligations());
    for (ObligationRule existing : active.obligations()) {
      if (!rules.remove(existing)) {
        return ChangeClass.EXPANSION;
      }
    }
    // A missing base rule denies (OBLIGATIONS_MISSING), so a new base rule can enable an operation.
    for (ObligationRule added : rules) {
      boolean hadBase =
          active.obligations().stream()
              .anyMatch(r -> r.isBaseRule() && r.operation() == added.operation());
      if (added.isBaseRule() && !hadBase) {
        return ChangeClass.EXPANSION;
      }
    }
    return ChangeClass.NARROWING;
  }
}
