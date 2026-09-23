package dev.fuzegate.domain.task;

/**
 * Trusted facts task-lifecycle guards may require. Every flag defaults to false (fail closed).
 *
 * @param activationAuthorized the Phase 7 activation service established the actor's authority
 *     (template bounds for a workflow; roles/MFA/quorum and a reviewed scope preview for a human)
 * @param freshValidationPassed the contract was re-validated against current company policy,
 *     template and actor authority immediately before resuming
 * @param trustedCompletionEvidence structured trusted business evidence satisfies the contract's
 *     completion conditions
 * @param trustedTimeEstablished expiry was evaluated against a trusted clock
 */
public record TaskTransitionContext(
    boolean activationAuthorized,
    boolean freshValidationPassed,
    boolean trustedCompletionEvidence,
    boolean trustedTimeEstablished) {

  public static final TaskTransitionContext NONE =
      new TaskTransitionContext(false, false, false, false);
}
