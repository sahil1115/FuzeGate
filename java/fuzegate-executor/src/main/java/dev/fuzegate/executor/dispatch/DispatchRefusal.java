package dev.fuzegate.executor.dispatch;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * Why the executor refused to dispatch. Every refusal happens before the provider is asked to do
 * anything; the codes are stable and carry no provider or credential content. The HTTP status is
 * what the internal route answers with.
 */
public enum DispatchRefusal {
  /** The platform dispatch guard is closed (always, until Phases 10 and 11 pass). */
  DISPATCH_DISABLED(503),
  /** No valid broker service token bound to these exact bytes. */
  UNAUTHENTICATED(401),
  /** The order does not parse strictly. */
  MALFORMED_ORDER(400),
  /** The operation is not the one this dispatcher serves through its registered adapter. */
  UNSUPPORTED_OPERATION(400),
  /** The envelope names another executor. */
  WRONG_EXECUTOR(403),
  /** The envelope's latest dispatch time has passed. */
  ENVELOPE_EXPIRED(409),
  /** The action's destination is not this executor's registered destination. */
  DESTINATION_MISMATCH(409),
  /** A durable record the envelope names does not exist. */
  PREREQUISITE_MISSING(409),
  /** The envelope differs from the durable intent it names. */
  ENVELOPE_MISMATCH(409),
  /** The resolved action differs from the durable action record. */
  ACTION_MISMATCH(409),
  /** This action is already being dispatched or finished. */
  ALREADY_DISPATCHED(409),
  /** Another worker holds a live claim on this intent's outbox entry (Phase 9). */
  CLAIM_HELD(409),
  /** This worker's claim was taken over, released or has lapsed (Phase 9). */
  CLAIM_STALE(409),
  /** The entry was claimed too often without a dispatch; recovery decides (Phase 9). */
  CLAIM_LIMIT(409),
  /** The task is not ACTIVE (paused, completed, expired or revoked). */
  TASK_NOT_ACTIVE(409),
  /** The task moved to another version or lifecycle generation. */
  TASK_STALE(409),
  /** The stored contract version does not match its digest or the envelope. */
  TASK_CONTRACT_MISMATCH(409),
  /** The run's environment is not the task's. */
  ENVIRONMENT_MISMATCH(409),
  /** The workload/run is no longer assigned to the task. */
  ASSIGNMENT_REVOKED(409),
  /** The run ended, was revoked or expired. */
  RUN_NOT_ACTIVE(409),
  /** The workload was revoked. */
  WORKLOAD_REVOKED(409),
  /** No ALLOW or REQUIRE_APPROVAL decision binds this action. */
  AUTHORIZATION_MISSING(409),
  /** The latest decision for the action denies it. */
  AUTHORIZATION_DENIED(409),
  /** The decision binds other policy, risk or task state than the envelope. */
  AUTHORIZATION_MISMATCH(409),
  /** A newer policy revision is active than the one that decided. */
  POLICY_STALE(409),
  /** No policy activation is recorded for the task's environment. */
  POLICY_UNAVAILABLE(503),
  /** The reservation is not held for this action (released, settled, expired, other action). */
  RESERVATION_NOT_HELD(409),
  /** The committed idempotency record does not bind this action and downstream key. */
  IDEMPOTENCY_RECORD_MISMATCH(409),
  /** The provider's key window no longer allows sending this key. */
  RESEND_WINDOW_CLOSED(409),
  /** The decision requires an approval but the envelope names no grant. */
  GRANT_MISSING(409),
  /** The envelope names a grant the decision does not require. */
  GRANT_UNEXPECTED(409),
  /** The grant is revoked, its approval invalidated, or it is not for this action/executor. */
  GRANT_NOT_CURRENT(409),
  /** The grant was not consumed by exactly this execution attempt. */
  GRANT_NOT_CLAIMED_BY_ATTEMPT(409),
  /** The grant's signature, key, lifetime or executor binding does not verify. */
  GRANT_INVALID(409),
  /** The grant was issued for a different action or state than the current one. */
  GRANT_BINDING_MISMATCH(409),
  /** The tenant is halted. */
  KILLED(409),
  /** The kill generation moved since the envelope was bound. */
  KILL_GENERATION_STALE(409),
  /** The kill state cannot be established. */
  KILL_STATE_UNAVAILABLE(503),
  /**
   * The supervisor's lease on the tenant's kill generation has run out (Phase 11): the kill path
   * cannot vouch for LIVE, so nothing is dispatched until it renews. Not permanent.
   */
  KILL_LEASE_EXPIRED(503),
  /** Re-resolution against the task and the provider refuses the target now. */
  SCOPE_REJECTED(409),
  /** Re-resolution yields other targets, recipient or destination than the action. */
  SCOPE_CHANGED(409),
  /** The provider's resource version moved since the envelope was bound. */
  TARGET_VERSION_STALE(409),
  /** The provider could not be asked for authoritative facts. */
  RESOLUTION_UNAVAILABLE(503),
  /** The credential provider cannot supply a credential. */
  CREDENTIAL_UNAVAILABLE(503),
  /** The durable store could not be read or written. */
  STORE_UNAVAILABLE(503),
  /**
   * The release checks on the rendered content refused it (Phase 12): caps, destination, data
   * class, own subject, trifecta, declassification, references, inert content or a raised risk.
   * Nothing was sent.
   */
  RELEASE_DENIED(409),
  /** A tenant canary is in the content: a tripwire was recorded and nothing was sent. */
  CANARY_DETECTED(409),
  /** A cumulative egress window would be exceeded; nothing was sent. */
  EGRESS_LIMIT_EXCEEDED(409),
  /** The run has a release tripwire; nothing is dispatched for it. */
  RELEASE_TRIPWIRE(409),
  /**
   * A required detector gave no valid signal, or the run's label cannot be read: the release is
   * held (not permanent: it may pass when the dependency answers, until its envelope expires).
   */
  RELEASE_HELD(503);

  /**
   * Refusals no retry of the same intent can overcome: the bound state moved on, a binding does not
   * match, or the authority behind the intent is gone (Phase 10, Checkpoint C2 observation R4). The
   * database parks an entry released with one of these and recovery abandons it at once; this set
   * mirrors {@code fuzegate.dispatch_refusal_is_permanent} (checked against it by a test).
   */
  private static final Set<DispatchRefusal> PERMANENT =
      Collections.unmodifiableSet(
          EnumSet.of(
              UNSUPPORTED_OPERATION,
              WRONG_EXECUTOR,
              ENVELOPE_EXPIRED,
              DESTINATION_MISMATCH,
              ENVELOPE_MISMATCH,
              ACTION_MISMATCH,
              TASK_NOT_ACTIVE,
              TASK_STALE,
              TASK_CONTRACT_MISMATCH,
              ENVIRONMENT_MISMATCH,
              ASSIGNMENT_REVOKED,
              RUN_NOT_ACTIVE,
              WORKLOAD_REVOKED,
              AUTHORIZATION_MISSING,
              AUTHORIZATION_DENIED,
              AUTHORIZATION_MISMATCH,
              POLICY_STALE,
              RESERVATION_NOT_HELD,
              IDEMPOTENCY_RECORD_MISMATCH,
              RESEND_WINDOW_CLOSED,
              GRANT_MISSING,
              GRANT_UNEXPECTED,
              GRANT_NOT_CURRENT,
              GRANT_NOT_CLAIMED_BY_ATTEMPT,
              GRANT_BINDING_MISMATCH,
              GRANT_INVALID,
              KILLED,
              KILL_GENERATION_STALE,
              SCOPE_CHANGED,
              SCOPE_REJECTED,
              TARGET_VERSION_STALE,
              RELEASE_DENIED,
              CANARY_DETECTED,
              EGRESS_LIMIT_EXCEEDED,
              RELEASE_TRIPWIRE));

  private final int httpStatus;

  DispatchRefusal(int httpStatus) {
    this.httpStatus = httpStatus;
  }

  public int httpStatus() {
    return httpStatus;
  }

  /** Whether no retry of the same intent can overcome this refusal. */
  public boolean permanent() {
    return PERMANENT.contains(this);
  }

  /** The permanent refusals (for the database cross-check). */
  public static Set<DispatchRefusal> permanentRefusals() {
    return PERMANENT;
  }
}
