package dev.fuzegate.contracts.model;

/**
 * Lifecycle event identifier.
 *
 * @param value exact identifier value
 */
public record EventId(String value) implements Identifier {

  public EventId {
    Identifier.require(value, STANDARD, "event_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
