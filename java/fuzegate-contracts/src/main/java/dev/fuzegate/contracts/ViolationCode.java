package dev.fuzegate.contracts;

/**
 * Stable rejection codes for contract parsing and validation. Codes are part of the external API
 * and are never renamed; messages never echo input values.
 */
public enum ViolationCode {
  /** Syntactically invalid JSON, including NaN/Infinity and other non-standard tokens. */
  MALFORMED_JSON,
  /** Bytes are not strict UTF-8 (overlong forms, encoded surrogates, truncation, BOM). */
  INVALID_ENCODING,
  /** A string contains an unpaired surrogate or a Unicode noncharacter. */
  INVALID_UNICODE,
  DOCUMENT_TOO_LARGE,
  NESTING_TOO_DEEP,
  STRING_TOO_LONG,
  COLLECTION_TOO_LARGE,
  /** The same member name (after escape decoding) appears twice in one object. */
  DUPLICATE_KEY,
  TRAILING_CONTENT,
  ROOT_NOT_OBJECT,
  /** Fractional or exponent numbers; contracts use integers only (money in minor units). */
  NON_INTEGER_NUMBER,
  /** Integer outside the I-JSON safe range or the field's declared range. */
  NUMBER_OUT_OF_RANGE,
  /** JSON null is never accepted; optional members are omitted instead. */
  NULL_NOT_ALLOWED,
  UNKNOWN_FIELD,
  /** A caller attempted to assert identity, authority, classification or task state. */
  UNTRUSTED_AUTHORITY_FIELD,
  MISSING_FIELD,
  INVALID_TYPE,
  /** Value outside the declared enum, constant, pattern or format. */
  INVALID_VALUE,
  /** Identifier outside the unambiguous ASCII identifier grammar. */
  INVALID_IDENTIFIER,
  /** Text not in Unicode Normalization Form C (FuzeGate rejects rather than normalizes). */
  TEXT_NOT_NFC,
  /** Text contains control, bidirectional-override or other forbidden characters. */
  FORBIDDEN_CHARACTER,
  DUPLICATE_SET_ITEM,
  UNSUPPORTED_SCHEMA_VERSION,
  UNSUPPORTED_ACTION,
  /** A cross-field rule was violated (e.g. exactly-one-of, disjoint sets, time ordering). */
  CONSTRAINT_VIOLATION,
  /** A stored digest does not match the digest recomputed from the content. */
  DIGEST_MISMATCH
}
