package dev.fuzegate.contracts.schema;

import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

/** Factory for the member types used by FuzeGate contracts. */
public final class Types {

  /** Largest I-JSON safe integer (2^53 - 1). */
  public static final long MAX_SAFE = 9_007_199_254_740_991L;

  public static final Pattern DIGEST = Pattern.compile("sha256:[0-9a-f]{64}");
  public static final Pattern NONCE = Pattern.compile("[0-9a-f]{32}");
  public static final Pattern REASON_CODE = Pattern.compile("[A-Z][A-Z0-9_]{1,63}");
  public static final Pattern OPAQUE_VERSION = Pattern.compile("[!-~]{1,128}");
  public static final Pattern CURRENCY = Pattern.compile("[A-Z]{3}");
  public static final Pattern TIMESTAMP =
      Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z");

  private Types() {}

  /**
   * Identifier grammar: ASCII letters/digits with interior '.', '_' or '-', starting and ending
   * with a letter or digit. Identifiers are compared exactly (case-sensitive, byte-wise) and are
   * never trimmed, case-folded or Unicode-normalized; non-ASCII is rejected, not normalized.
   */
  public static Pattern identifierPattern(int maxLength) {
    return Pattern.compile("[A-Za-z0-9](?:[A-Za-z0-9._-]{0," + (maxLength - 2) + "}[A-Za-z0-9])?");
  }

  public static StringSpec identifier(String description) {
    return identifier(64, description);
  }

  public static StringSpec identifier(int maxLength, String description) {
    return new StringSpec(
        StringKind.IDENTIFIER, maxLength, identifierPattern(maxLength), List.of(), description);
  }

  public static StringSpec text(int maxCodePoints, String description) {
    return new StringSpec(StringKind.TEXT, maxCodePoints, null, List.of(), description);
  }

  public static <E extends Enum<E> & WireEnum> StringSpec enumOf(
      Class<E> type, String description) {
    List<String> values = Arrays.stream(type.getEnumConstants()).map(WireEnum::wire).toList();
    return enumValues(values, description);
  }

  public static <E extends Enum<E> & WireEnum> StringSpec enumSubset(
      String description, List<E> values) {
    return enumValues(values.stream().map(WireEnum::wire).toList(), description);
  }

  private static StringSpec enumValues(List<String> values, String description) {
    int max = values.stream().mapToInt(String::length).max().orElse(1);
    return new StringSpec(StringKind.ENUM, max, null, values, description);
  }

  public static StringSpec constant(String value, String description) {
    return new StringSpec(StringKind.CONSTANT, value.length(), null, List.of(value), description);
  }

  public static StringSpec currency(String description) {
    return new StringSpec(StringKind.CURRENCY, 3, CURRENCY, List.of(), description);
  }

  public static StringSpec timestamp(String description) {
    return new StringSpec(StringKind.TIMESTAMP, 24, TIMESTAMP, List.of(), description);
  }

  public static StringSpec digest(String description) {
    return new StringSpec(StringKind.PATTERN, 71, DIGEST, List.of(), description);
  }

  public static StringSpec nonce(String description) {
    return new StringSpec(StringKind.PATTERN, 32, NONCE, List.of(), description);
  }

  public static StringSpec reasonCode(String description) {
    return new StringSpec(StringKind.PATTERN, 64, REASON_CODE, List.of(), description);
  }

  public static StringSpec opaqueVersion(String description) {
    return new StringSpec(StringKind.PATTERN, 128, OPAQUE_VERSION, List.of(), description);
  }

  public static IntegerSpec integer(long minimum, long maximum, String description) {
    if (maximum > MAX_SAFE || minimum < -MAX_SAFE || minimum > maximum) {
      throw new IllegalArgumentException("invalid integer range");
    }
    return new IntegerSpec(minimum, maximum, description);
  }

  public static IntegerSpec nonNegative(String description) {
    return integer(0, MAX_SAFE, description);
  }

  public static BooleanSpec bool(String description) {
    return new BooleanSpec(description);
  }

  public static ArraySpec list(TypeSpec items, int min, int max, String description) {
    return new ArraySpec(items, min, max, false, description);
  }

  public static ArraySpec set(TypeSpec items, int min, int max, String description) {
    return new ArraySpec(items, min, max, true, description);
  }

  public static MapSpec map(StringSpec keys, TypeSpec values, int maxEntries, String description) {
    return new MapSpec(keys, values, maxEntries, description);
  }
}
