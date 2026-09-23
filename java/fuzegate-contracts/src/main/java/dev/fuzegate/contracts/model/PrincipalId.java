package dev.fuzegate.contracts.model;

/**
 * Human or trusted-workflow principal identifier.
 *
 * @param value exact identifier value
 */
public record PrincipalId(String value) implements Identifier {

  public PrincipalId {
    Identifier.require(value, STANDARD, "principal_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
