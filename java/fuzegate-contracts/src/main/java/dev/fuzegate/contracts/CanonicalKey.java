package dev.fuzegate.contracts;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonValue;

/** Sort/identity key for set members that are objects: their RFC 8785 canonical string. */
public final class CanonicalKey {

  private CanonicalKey() {}

  public static String of(JsonValue value) {
    return CanonicalJson.string(value);
  }
}
