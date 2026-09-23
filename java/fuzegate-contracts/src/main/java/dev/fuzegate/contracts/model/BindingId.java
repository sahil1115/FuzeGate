package dev.fuzegate.contracts.model;

/**
 * Trusted task binding (assignment) identifier.
 *
 * @param value exact identifier value
 */
public record BindingId(String value) implements Identifier {

  public BindingId {
    Identifier.require(value, STANDARD, "binding_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
