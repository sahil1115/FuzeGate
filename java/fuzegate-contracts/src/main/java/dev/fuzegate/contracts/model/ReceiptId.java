package dev.fuzegate.contracts.model;

/**
 * Outcome receipt identifier.
 *
 * @param value exact identifier value
 */
public record ReceiptId(String value) implements Identifier {

  public ReceiptId {
    Identifier.require(value, STANDARD, "receipt_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
