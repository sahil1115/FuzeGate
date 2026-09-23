package dev.fuzegate.contracts.model;

/**
 * Task change request identifier.
 *
 * @param value exact identifier value
 */
public record ChangeRequestId(String value) implements Identifier {

  public ChangeRequestId {
    Identifier.require(value, STANDARD, "change_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
