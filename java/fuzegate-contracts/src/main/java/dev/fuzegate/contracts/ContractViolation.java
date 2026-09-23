package dev.fuzegate.contracts;

import java.io.Serial;

/**
 * Rejection of an input or record. Carries a stable {@link ViolationCode} and a JSON Pointer path;
 * the message never contains input values, which may be secrets or attacker-controlled content.
 */
public final class ContractViolation extends RuntimeException {

  @Serial private static final long serialVersionUID = 1L;

  private final ViolationCode code;
  private final String path;

  public ContractViolation(ViolationCode code, String path, String detail) {
    super(code + " at " + (path.isEmpty() ? "/" : path) + ": " + detail);
    this.code = code;
    this.path = path;
  }

  public ViolationCode code() {
    return code;
  }

  /** JSON Pointer (RFC 6901) of the offending location; empty string for the document root. */
  public String path() {
    return path;
  }
}
