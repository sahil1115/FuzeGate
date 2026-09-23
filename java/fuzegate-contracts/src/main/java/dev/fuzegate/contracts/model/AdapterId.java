package dev.fuzegate.contracts.model;

/**
 * Registered adapter identifier.
 *
 * @param value exact identifier value
 */
public record AdapterId(String value) implements Identifier {

  public AdapterId {
    Identifier.require(value, STANDARD, "adapter_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
