package dev.fuzegate.contracts.model;

/**
 * Opaque provider correlation or evidence reference.
 *
 * @param value exact identifier value
 */
public record ExternalRef(String value) implements Identifier {

  public ExternalRef {
    Identifier.require(value, LONG, "external_ref");
  }

  @Override
  public String toString() {
    return value;
  }
}
