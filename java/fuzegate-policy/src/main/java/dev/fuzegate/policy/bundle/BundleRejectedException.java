package dev.fuzegate.policy.bundle;

/** A bundle was refused; the message never contains key material or policy text. */
public final class BundleRejectedException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final BundleRejection reason;

  public BundleRejectedException(BundleRejection reason, String detail) {
    super(reason + ": " + detail);
    this.reason = reason;
  }

  public BundleRejection reason() {
    return reason;
  }
}
