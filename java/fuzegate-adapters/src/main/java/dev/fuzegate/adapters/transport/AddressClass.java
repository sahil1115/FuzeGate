package dev.fuzegate.adapters.transport;

/** Security class of a resolved network address (ADR-0010). */
public enum AddressClass {
  /** Globally routable unicast. Allowed only for destinations without registered private ranges. */
  PUBLIC,
  /**
   * Loopback, RFC 1918, shared (CGNAT) or unique-local space. Allowed only inside the private
   * ranges explicitly registered for that one destination.
   */
  PRIVATE,
  /** Link-local space and known cloud metadata endpoints. Never allowed, even if registered. */
  METADATA,
  /**
   * Unspecified, multicast, broadcast, reserved, documentation, benchmarking and transition (6to4,
   * Teredo, IPv4-compatible) addresses. Never allowed.
   */
  NON_ROUTABLE
}
