package dev.fuzegate.control.human;

/** Why a human's credential was refused. The API answers 401 (or 503 when the IdP is down). */
public enum HumanRejection {
  MISSING_CREDENTIAL,
  MALFORMED,
  UNSUPPORTED_ALGORITHM,
  FORBIDDEN_HEADER,
  BAD_SIGNATURE,
  WRONG_ISSUER,
  WRONG_AUDIENCE,
  EXPIRED,
  NOT_YET_VALID,
  MISSING_CLAIM,
  INVALID_CLAIM,
  /** {@code auth_time} is older than the configured maximum age. */
  AUTHENTICATION_STALE,
  /** The IdP's discovery document or keys could not be fetched: fail closed. */
  IDP_UNAVAILABLE,
  /** A valid token for a person FuzeGate has no mapping for, or a suspended one. */
  UNMAPPED_IDENTITY;

  public HumanAuthenticationException exception() {
    return new HumanAuthenticationException(this);
  }
}
