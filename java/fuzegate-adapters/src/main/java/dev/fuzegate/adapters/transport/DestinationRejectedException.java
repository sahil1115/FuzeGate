package dev.fuzegate.adapters.transport;

import java.net.UnknownHostException;

/**
 * A resolved address (or host) is not allowed for the destination. It is raised while resolving,
 * before any connection is opened, or by the peer binding after connecting and before any request
 * byte is written; either way nothing was sent.
 */
public final class DestinationRejectedException extends UnknownHostException {

  private static final long serialVersionUID = 1L;

  private final String reason;

  DestinationRejectedException(String reason) {
    super(reason);
    this.reason = reason;
  }

  /** Stable reason code. */
  public String reason() {
    return reason;
  }
}
