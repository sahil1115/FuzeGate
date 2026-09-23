package dev.fuzegate.contracts.model;

/**
 * Registered destination identifier.
 *
 * @param value exact identifier value
 */
public record DestinationId(String value) implements Identifier {

  public DestinationId {
    Identifier.require(value, STANDARD, "destination_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
