package dev.fuzegate.contracts.json;

/**
 * Immutable JSON value tree produced by {@link StrictJsonParser}. Numbers are integers only (I-JSON
 * safe range); the tree never contains floating point values.
 */
public sealed interface JsonValue
    permits JsonObject, JsonArray, JsonString, JsonInteger, JsonBoolean, JsonNull {

  /** Short JSON type name used in violation messages. */
  String typeName();
}
