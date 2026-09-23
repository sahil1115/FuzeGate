package dev.fuzegate.domain.action;

import java.io.Serial;

/** A requested state change is not allowed; the persisted state must not change. */
public final class IllegalTransitionException extends RuntimeException {

  @Serial private static final long serialVersionUID = 1L;

  private final String reasonCode;

  public IllegalTransitionException(String reasonCode, String detail) {
    super(reasonCode + ": " + detail);
    this.reasonCode = reasonCode;
  }

  public String reasonCode() {
    return reasonCode;
  }
}
