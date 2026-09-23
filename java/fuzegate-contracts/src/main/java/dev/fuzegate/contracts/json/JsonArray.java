package dev.fuzegate.contracts.json;

import java.util.List;

/** An immutable JSON array. */
public record JsonArray(List<JsonValue> items) implements JsonValue {

  public JsonArray {
    items = List.copyOf(items);
  }

  @Override
  public String typeName() {
    return "array";
  }
}
