package dev.fuzegate.identity;

/** An identity was rejected. The message never contains token contents or claim values. */
public final class IdentityRejectedException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final Rejection rejection;

  public IdentityRejectedException(Rejection rejection) {
    super("identity rejected: " + rejection.name());
    this.rejection = rejection;
  }

  public Rejection rejection() {
    return rejection;
  }
}
