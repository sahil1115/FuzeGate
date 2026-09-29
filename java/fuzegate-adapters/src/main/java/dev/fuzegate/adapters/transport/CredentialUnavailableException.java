package dev.fuzegate.adapters.transport;

/**
 * The credential provider cannot supply a credential right now (FS-05). The transport turns it into
 * {@link TransportResult.NotSent} before any byte leaves: no request is made without a credential,
 * and there is no fallback credential. The message is a fixed reason code and never contains
 * credential material; no cause is attached, so a provider's own exception text cannot leak through
 * it.
 */
public final class CredentialUnavailableException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  private final String reason;

  /**
   * Creates the exception.
   *
   * @param reason stable reason code (upper-case letters, digits and underscores)
   */
  public CredentialUnavailableException(String reason) {
    super(checked(reason), null, false, false);
    this.reason = reason;
  }

  public String reason() {
    return reason;
  }

  private static String checked(String reason) {
    if (reason == null || !reason.matches("[A-Z][A-Z0-9_]{1,63}")) {
      throw new IllegalArgumentException("reason must be a stable reason code");
    }
    return reason;
  }
}
