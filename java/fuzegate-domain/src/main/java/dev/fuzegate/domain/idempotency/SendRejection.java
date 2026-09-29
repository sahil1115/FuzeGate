package dev.fuzegate.domain.idempotency;

/**
 * Why a send path refused to contact the provider (ADR-0010). Nothing was sent in every case, so
 * the action's outcome is unaffected by the refusal.
 */
public enum SendRejection {
  /** The trusted resolution is not the resolution of this action (order, amount, targets...). */
  RESOLUTION_MISMATCH,
  /** The action's request digest is not the canonical digest of its own request. */
  NOT_CANONICAL_REQUEST,
  /** No committed idempotency record exists for the action's scope. */
  RECORD_MISSING,
  /** The store could not be read. */
  RECORD_UNAVAILABLE,
  /** The record belongs to another tenant, principal, workload, operation or caller key. */
  RECORD_SCOPE_MISMATCH,
  /** The record was created for another action. */
  RECORD_FOR_ANOTHER_ACTION,
  /** The record was created for another canonical request. */
  REQUEST_DIGEST_MISMATCH,
  /** The provider may have forgotten the key: reconcile by lookup, never resend. */
  RESEND_WINDOW_CLOSED
}
