package dev.fuzegate.contracts.schema;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonNull;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.StrictJsonParser;
import java.util.Currency;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Validates a parsed JSON tree against a {@link TypeSpec}. Deterministic order: unknown or
 * authority-asserting members are rejected first (security signal), then missing required members,
 * then member values in document order.
 */
public final class SchemaValidator {

  private SchemaValidator() {}

  public static void validate(TypeSpec spec, JsonValue value, String path) {
    if (value instanceof JsonNull) {
      throw new ContractViolation(ViolationCode.NULL_NOT_ALLOWED, path, "null is not allowed");
    }
    switch (spec) {
      case StringSpec s -> validateString(s, value, path);
      case IntegerSpec i -> validateInteger(i, value, path);
      case BooleanSpec ignored -> {
        if (!(value instanceof JsonBoolean)) {
          throw typeError(path, "boolean", value);
        }
      }
      case ArraySpec a -> validateArray(a, value, path);
      case ObjectSpec o -> validateObject(o, value, path);
      case MapSpec m -> validateMap(m, value, path);
    }
  }

  private static void validateString(StringSpec spec, JsonValue value, String path) {
    if (!(value instanceof JsonString(String text))) {
      throw typeError(path, "string", value);
    }
    if (text.codePointCount(0, text.length()) > spec.maxCodePoints()) {
      throw new ContractViolation(ViolationCode.STRING_TOO_LONG, path, "string too long");
    }
    switch (spec.kind()) {
      case IDENTIFIER -> {
        if (!spec.pattern().matcher(text).matches()) {
          throw new ContractViolation(
              ViolationCode.INVALID_IDENTIFIER, path, "not a valid unambiguous identifier");
        }
      }
      case TEXT -> TextRules.check(text, path);
      case ENUM, CONSTANT -> {
        if (!spec.allowed().contains(text)) {
          throw new ContractViolation(ViolationCode.INVALID_VALUE, path, "value not allowed");
        }
      }
      case CURRENCY -> {
        if (!spec.pattern().matcher(text).matches() || !knownCurrency(text)) {
          throw new ContractViolation(ViolationCode.INVALID_VALUE, path, "unknown currency");
        }
      }
      case TIMESTAMP -> Timestamps.parse(text, path);
      case PATTERN -> {
        if (!spec.pattern().matcher(text).matches()) {
          throw new ContractViolation(ViolationCode.INVALID_VALUE, path, "value format");
        }
      }
    }
  }

  /** ISO 4217 code known to the JDK with defined minor units (excludes XAU, XXX and similar). */
  public static boolean knownCurrency(String code) {
    try {
      Currency currency = Currency.getInstance(code);
      return currency.getDefaultFractionDigits() >= 0;
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  private static void validateInteger(IntegerSpec spec, JsonValue value, String path) {
    if (!(value instanceof JsonInteger(long number))) {
      throw typeError(path, "integer", value);
    }
    if (number < spec.minimum() || number > spec.maximum()) {
      throw new ContractViolation(ViolationCode.NUMBER_OUT_OF_RANGE, path, "integer out of range");
    }
  }

  private static void validateArray(ArraySpec spec, JsonValue value, String path) {
    if (!(value instanceof JsonArray array)) {
      throw typeError(path, "array", value);
    }
    int size = array.items().size();
    if (size > spec.maxItems()) {
      throw new ContractViolation(ViolationCode.COLLECTION_TOO_LARGE, path, "too many items");
    }
    if (size < spec.minItems()) {
      throw new ContractViolation(ViolationCode.CONSTRAINT_VIOLATION, path, "too few items");
    }
    Set<String> seen = new HashSet<>();
    for (int i = 0; i < size; i++) {
      JsonValue item = array.items().get(i);
      validate(spec.items(), item, path + "/" + i);
      if (spec.set() && !seen.add(CanonicalJson.string(item))) {
        throw new ContractViolation(ViolationCode.DUPLICATE_SET_ITEM, path + "/" + i, "duplicate");
      }
    }
  }

  private static void validateObject(ObjectSpec spec, JsonValue value, String path) {
    if (!(value instanceof JsonObject object)) {
      throw typeError(path, "object", value);
    }
    for (String name : object.members().keySet()) {
      if (!spec.fields().containsKey(name)) {
        String memberPath = path + "/" + StrictJsonParser.escapePointer(name);
        if (AuthorityFields.isAuthorityAssertion(name)) {
          throw new ContractViolation(
              ViolationCode.UNTRUSTED_AUTHORITY_FIELD,
              memberPath,
              "caller may not assert identity, authority, classification or task state");
        }
        throw new ContractViolation(ViolationCode.UNKNOWN_FIELD, memberPath, "unknown member");
      }
    }
    for (FieldSpec field : spec.fields().values()) {
      if (field.required() && !object.members().containsKey(field.name())) {
        throw new ContractViolation(
            ViolationCode.MISSING_FIELD, path + "/" + field.name(), "required member missing");
      }
    }
    for (Map.Entry<String, JsonValue> member : object.members().entrySet()) {
      FieldSpec field = spec.fields().get(member.getKey());
      validate(field.type(), member.getValue(), path + "/" + member.getKey());
    }
  }

  private static void validateMap(MapSpec spec, JsonValue value, String path) {
    if (!(value instanceof JsonObject object)) {
      throw typeError(path, "object", value);
    }
    if (object.members().size() > spec.maxEntries()) {
      throw new ContractViolation(ViolationCode.COLLECTION_TOO_LARGE, path, "too many entries");
    }
    for (Map.Entry<String, JsonValue> entry : object.members().entrySet()) {
      String entryPath = path + "/" + StrictJsonParser.escapePointer(entry.getKey());
      validate(spec.keys(), new JsonString(entry.getKey()), entryPath);
      validate(spec.values(), entry.getValue(), entryPath);
    }
  }

  private static ContractViolation typeError(String path, String expected, JsonValue actual) {
    return new ContractViolation(
        ViolationCode.INVALID_TYPE,
        path,
        "expected " + expected + " but found " + actual.typeName());
  }
}
