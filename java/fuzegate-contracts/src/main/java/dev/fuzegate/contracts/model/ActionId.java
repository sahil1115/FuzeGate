package dev.fuzegate.contracts.model;

/**
 * FuzeGate-assigned action identifier.
 *
 * @param value exact identifier value
 */
public record ActionId(String value) implements Identifier {

  public ActionId {
    Identifier.require(value, STANDARD, "action_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
