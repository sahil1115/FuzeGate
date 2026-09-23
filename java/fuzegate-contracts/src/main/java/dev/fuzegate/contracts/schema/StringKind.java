package dev.fuzegate.contracts.schema;

/** Semantic kinds of string members, each with fixed validation rules. */
public enum StringKind {
  /** Opaque ASCII identifier: exact, case-sensitive, never normalized. */
  IDENTIFIER,
  /** Human-readable Unicode text: NFC required, no control or bidi-override characters. */
  TEXT,
  /** One value from a closed set. */
  ENUM,
  /** Exactly one fixed value (e.g. a schema version). */
  CONSTANT,
  /** ISO 4217 alphabetic currency code known to the JDK with defined minor units. */
  CURRENCY,
  /** UTC timestamp with exactly millisecond precision: {@code yyyy-MM-ddTHH:mm:ss.SSSZ}. */
  TIMESTAMP,
  /** Any other fixed-pattern token (digests, nonces, reason codes, opaque versions). */
  PATTERN
}
