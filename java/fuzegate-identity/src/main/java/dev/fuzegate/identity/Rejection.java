package dev.fuzegate.identity;

/**
 * Internal reason an identity was not accepted. Callers never see these: every rejection becomes
 * the same agent-facing {@code UNAUTHENTICATED}, so the reason cannot be used as an oracle.
 */
public enum Rejection {
  MISSING_CREDENTIAL,
  MALFORMED,
  FORBIDDEN_HEADER,
  UNSUPPORTED_ALGORITHM,
  WRONG_TYPE,
  UNKNOWN_KEY,
  BAD_SIGNATURE,
  WRONG_ISSUER,
  WRONG_AUDIENCE,
  EXPIRED,
  NOT_YET_VALID,
  LIFETIME_TOO_LONG,
  MISSING_CLAIM,
  INVALID_CLAIM,
  REVOKED,
  UNKNOWN_SUBJECT,
  BINDING_MISMATCH,
  NOT_CONFIGURED
}
