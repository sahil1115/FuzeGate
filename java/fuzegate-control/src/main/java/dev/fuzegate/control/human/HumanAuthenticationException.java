package dev.fuzegate.control.human;

/** A human's credential was refused; carries only the stable reason, never token contents. */
public final class HumanAuthenticationException extends RuntimeException {
  private static final long serialVersionUID = 1L;
  private final HumanRejection rejection;

  public HumanAuthenticationException(HumanRejection rejection) {
    super(rejection.name());
    this.rejection = rejection;
  }

  public HumanRejection rejection() {
    return rejection;
  }
}
