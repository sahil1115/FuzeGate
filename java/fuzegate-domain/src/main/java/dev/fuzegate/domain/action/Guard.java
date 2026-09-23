package dev.fuzegate.domain.action;

import java.util.function.Predicate;

/** Named guard conditions on action transitions. */
public enum Guard {
  NONE("no additional condition", c -> true),
  DISPATCH_PERMITTED_AND_FENCED(
      "sensitive dispatch permitted by the platform guard and a fenced claim is held",
      c -> c.sensitiveDispatchPermitted() && c.fencedClaimHeld()),
  NO_EFFECT_ESTABLISHED(
      "no external effect is established", TransitionContext::noEffectEstablished),
  AUTHORITATIVE_EVIDENCE(
      "authoritative reconciliation evidence",
      TransitionContext::authoritativeReconciliationEvidence);

  private final String description;

  // Stateless method references over an immutable record.
  @SuppressWarnings("ImmutableEnumChecker")
  private final Predicate<TransitionContext> condition;

  Guard(String description, Predicate<TransitionContext> condition) {
    this.description = description;
    this.condition = condition;
  }

  public String description() {
    return description;
  }

  public boolean holds(TransitionContext context) {
    return condition.test(context);
  }
}
