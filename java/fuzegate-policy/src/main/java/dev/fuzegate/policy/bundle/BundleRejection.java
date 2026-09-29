package dev.fuzegate.policy.bundle;

/** Stable reasons a policy bundle is refused. None of them is ever returned to a workload. */
public enum BundleRejection {
  /** Not a strictly valid bundle file (size, JSON, schema, value rules). */
  MALFORMED,
  /** The signed member is not in FuzeGate's exact re-encoded form. */
  NON_CANONICAL,
  /** A signature names a key that is not pinned. */
  UNKNOWN_KEY,
  /** A signing key is past its end of validity. */
  KEY_EXPIRED,
  /** A signing key is not scoped to the bundle's tenant. */
  KEY_NOT_SCOPED,
  /** A signature does not verify (tampered contents or wrong key). */
  BAD_SIGNATURE,
  /** No valid AUTHOR signature. */
  NOT_AUTHOR_SIGNED,
  /** Written for a different Cedar schema. */
  SCHEMA_MISMATCH,
  /** Signed in the future beyond the allowed clock skew. */
  ISSUED_IN_FUTURE,
  /** Past its end of validity. */
  EXPIRED,
  /** Revision lower than the active revision (rollback). */
  ROLLBACK,
  /** Same revision as the active bundle but different contents. */
  EQUIVOCATION,
  /** Possibly expands authority but lacks an independent REVIEWER signature. */
  EXPANSION_UNREVIEWED,
  /** The evaluator refused the policies (Cedar syntax, schema validation or declared effect). */
  INVALID_POLICIES,
  /** Could not be prepared in the evaluator (unavailable or timed out). */
  EVALUATOR_UNAVAILABLE;
}
