package dev.fuzegate.contracts.schema;

import java.util.List;
import java.util.regex.Pattern;

/**
 * A string member.
 *
 * @param kind semantic kind
 * @param maxCodePoints maximum length in Unicode code points (JSON Schema {@code maxLength})
 * @param pattern full-match pattern, or null
 * @param allowed allowed values for ENUM/CONSTANT kinds, otherwise empty
 * @param description human-readable description
 */
public record StringSpec(
    StringKind kind, int maxCodePoints, Pattern pattern, List<String> allowed, String description)
    implements TypeSpec {

  public StringSpec {
    allowed = List.copyOf(allowed);
  }

  public StringSpec describedAs(String text) {
    return new StringSpec(kind, maxCodePoints, pattern, allowed, text);
  }
}
