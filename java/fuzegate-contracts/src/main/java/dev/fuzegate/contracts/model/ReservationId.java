package dev.fuzegate.contracts.model;

/**
 * Budget reservation identifier.
 *
 * @param value exact identifier value
 */
public record ReservationId(String value) implements Identifier {

  public ReservationId {
    Identifier.require(value, STANDARD, "reservation_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
