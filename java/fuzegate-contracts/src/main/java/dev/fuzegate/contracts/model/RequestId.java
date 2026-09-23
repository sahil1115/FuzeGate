package dev.fuzegate.contracts.model;

/**
 * Caller correlation identifier; carries no authority.
 *
 * @param value exact identifier value
 */
public record RequestId(String value) implements Identifier {

  public RequestId {
    Identifier.require(value, STANDARD, "request_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
