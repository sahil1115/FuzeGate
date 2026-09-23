package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.schema.WireEnum;
import java.util.List;
import java.util.function.Function;

/** Encoding helpers for contract collections. */
public final class Wire {

  private Wire() {}

  public static JsonArray enums(List<? extends WireEnum> values) {
    return new JsonArray(values.stream().map(v -> (JsonValue) new JsonString(v.wire())).toList());
  }

  public static JsonArray ids(List<? extends Identifier> values) {
    return new JsonArray(values.stream().map(v -> (JsonValue) new JsonString(v.value())).toList());
  }

  public static <T> JsonArray objects(List<T> values, Function<T, JsonObject> encoder) {
    return new JsonArray(values.stream().map(v -> (JsonValue) encoder.apply(v)).toList());
  }

  public static JsonString id(Identifier id) {
    return new JsonString(id.value());
  }
}
