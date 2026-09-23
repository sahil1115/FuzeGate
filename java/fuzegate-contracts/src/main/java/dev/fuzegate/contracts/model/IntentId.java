package dev.fuzegate.contracts.model;

/**
 * Durable execution intent (execution attempt) identifier.
 *
 * @param value exact identifier value
 */
public record IntentId(String value) implements Identifier {

  public IntentId {
    Identifier.require(value, STANDARD, "intent_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
