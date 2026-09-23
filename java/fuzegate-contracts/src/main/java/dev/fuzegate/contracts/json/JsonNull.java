package dev.fuzegate.contracts.json;

/** JSON null. Parsed so it can be rejected with a precise code; contracts never accept it. */
public enum JsonNull implements JsonValue {
  INSTANCE;

  @Override
  public String typeName() {
    return "null";
  }
}
