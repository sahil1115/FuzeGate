package dev.fuzegate.contracts.schema;

/**
 * An integer member (never fractional).
 *
 * @param minimum inclusive minimum
 * @param maximum inclusive maximum (at most 2^53 - 1)
 * @param description human-readable description
 */
public record IntegerSpec(long minimum, long maximum, String description) implements TypeSpec {

  public IntegerSpec describedAs(String text) {
    return new IntegerSpec(minimum, maximum, text);
  }
}
