package dev.fuzegate.contracts.model;

/**
 * Protected-system resource identifier (customer, order, ticket, payment).
 *
 * @param value exact identifier value
 */
public record ResourceId(String value) implements Identifier {

  public ResourceId {
    Identifier.require(value, STANDARD, "resource_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
