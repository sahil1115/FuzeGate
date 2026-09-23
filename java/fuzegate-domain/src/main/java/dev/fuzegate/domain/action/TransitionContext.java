package dev.fuzegate.domain.action;

/**
 * Trusted facts a transition guard may require. Every flag defaults to false (fail closed).
 *
 * @param sensitiveDispatchPermitted the platform SensitiveDispatchGuard currently permits dispatch
 *     (always false until Phases 10/11 make every security dependency READY)
 * @param fencedClaimHeld the executor holds the fenced, single-owner claim on the outbox entry
 * @param noEffectEstablished it is established that no external effect occurred (nothing was sent,
 *     the executor's pre-send check refused, or the provider authoritatively confirmed none)
 * @param authoritativeReconciliationEvidence provider lookup by stable correlation/idempotency key
 *     returned an authoritative answer
 */
public record TransitionContext(
    boolean sensitiveDispatchPermitted,
    boolean fencedClaimHeld,
    boolean noEffectEstablished,
    boolean authoritativeReconciliationEvidence) {

  public static final TransitionContext NONE = new TransitionContext(false, false, false, false);
}
