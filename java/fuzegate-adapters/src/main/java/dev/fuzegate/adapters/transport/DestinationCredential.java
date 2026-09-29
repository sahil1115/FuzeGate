package dev.fuzegate.adapters.transport;

/**
 * Supplies the protected-system credential at call time. Only the executor's credential provider
 * implements this; the broker and the workload never hold it (INV-02). The transport attaches it
 * only to requests for its one approved destination and never follows a redirect, so it is never
 * forwarded elsewhere. Implementations must never log the value.
 */
@FunctionalInterface
public interface DestinationCredential {

  /** The current bearer credential. */
  String bearerToken();
}
