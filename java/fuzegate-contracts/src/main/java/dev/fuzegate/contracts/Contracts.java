package dev.fuzegate.contracts;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.SchemaValidator;
import java.util.function.Function;

/**
 * Entry points for decoding contracts: strict parse, then closed-schema validation, then typed
 * construction (whose constructors enforce cross-field rules). Every failure is a {@link
 * ContractViolation}.
 */
public final class Contracts {

  private Contracts() {}

  public static <T> T decode(ObjectSpec spec, JsonObject tree, Function<Fields, T> decoder) {
    SchemaValidator.validate(spec, tree, "");
    return decoder.apply(new Fields(tree, ""));
  }

  public static <T> T parse(
      byte[] document, ParseLimits limits, ObjectSpec spec, Function<Fields, T> decoder) {
    return decode(spec, StrictJsonParser.parseObject(document, limits), decoder);
  }

  /** Decodes a trusted record read back from storage (still fully validated). */
  public static <T> T parseTrusted(byte[] document, ObjectSpec spec, Function<Fields, T> decoder) {
    return parse(document, ParseLimits.TRUSTED_RECORD, spec, decoder);
  }
}
