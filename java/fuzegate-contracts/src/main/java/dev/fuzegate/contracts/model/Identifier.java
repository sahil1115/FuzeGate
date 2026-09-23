package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.schema.Types;
import java.util.regex.Pattern;

/**
 * A typed opaque identifier. Identifiers are exact, case-sensitive ASCII strings (see {@link
 * Types#identifierPattern}); FuzeGate never trims, case-folds or Unicode-normalizes them, so two
 * distinct identifiers can never be merged into one. Distinct Java types prevent swapping, e.g., a
 * tenant id for a task id.
 */
public interface Identifier {

  Pattern STANDARD = Types.identifierPattern(64);
  Pattern LONG = Types.identifierPattern(128);

  String value();

  static String require(String value, Pattern pattern, String field) {
    if (value == null || !pattern.matcher(value).matches()) {
      throw new ContractViolation(
          ViolationCode.INVALID_IDENTIFIER, "/" + field, "not a valid unambiguous identifier");
    }
    return value;
  }
}
