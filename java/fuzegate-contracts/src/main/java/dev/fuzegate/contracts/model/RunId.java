package dev.fuzegate.contracts.model;

/**
 * Agent run identifier; derived from verified infrastructure.
 *
 * @param value exact identifier value
 */
public record RunId(String value) implements Identifier {

  public RunId {
    Identifier.require(value, STANDARD, "run_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
