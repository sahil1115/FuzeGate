package dev.fuzegate.contracts.model;

/**
 * Approval grant identifier.
 *
 * @param value exact identifier value
 */
public record GrantId(String value) implements Identifier {

  public GrantId {
    Identifier.require(value, STANDARD, "grant_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
