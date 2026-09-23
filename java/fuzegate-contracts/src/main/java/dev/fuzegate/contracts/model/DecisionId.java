package dev.fuzegate.contracts.model;

/**
 * Policy decision identifier.
 *
 * @param value exact identifier value
 */
public record DecisionId(String value) implements Identifier {

  public DecisionId {
    Identifier.require(value, STANDARD, "decision_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
