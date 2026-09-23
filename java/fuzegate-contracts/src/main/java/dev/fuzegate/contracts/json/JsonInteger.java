package dev.fuzegate.contracts.json;

/** A JSON integer within the I-JSON safe range [-(2^53-1), 2^53-1] (RFC 7493, RFC 8785). */
public record JsonInteger(long value) implements JsonValue {

  /** Largest integer exactly representable as an IEEE 754 double: 2^53 - 1. */
  public static final long MAX_SAFE = 9_007_199_254_740_991L;

  public JsonInteger {
    if (value > MAX_SAFE || value < -MAX_SAFE) {
      throw new IllegalArgumentException("integer outside the I-JSON safe range");
    }
  }

  @Override
  public String typeName() {
    return "integer";
  }
}
