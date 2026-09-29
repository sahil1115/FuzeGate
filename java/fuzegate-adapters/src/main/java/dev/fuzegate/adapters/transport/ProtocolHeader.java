package dev.fuzegate.adapters.transport;

import java.util.regex.Pattern;

/**
 * The only request headers an adapter may set besides the credential. Values are bounded printable
 * ASCII (no CR/LF), so no header or request can be smuggled; host, proxy, forwarding and
 * authorization headers cannot be set at all.
 */
public enum ProtocolHeader {
  IDEMPOTENCY_KEY("Idempotency-Key"),
  IF_MATCH("If-Match"),
  /** The latest instant the provider may start executing the request (Phase 10 fencing). */
  REQUEST_DEADLINE("Request-Deadline"),
  /**
   * The SHA-256 of the key replacing the executor's current provider key (Phase 11 rotation). Only
   * the digest is sent; the new key never leaves the executor.
   */
  REPLACEMENT_KEY_DIGEST("Replacement-Key-Sha256");

  private static final Pattern VALUE = Pattern.compile("[\\x21-\\x7e]{1,256}");

  private final String headerName;

  ProtocolHeader(String headerName) {
    this.headerName = headerName;
  }

  public String headerName() {
    return headerName;
  }

  String checked(String value) {
    if (value == null || !VALUE.matcher(value).matches()) {
      throw new IllegalArgumentException(headerName + " value has an invalid form");
    }
    return value;
  }
}
