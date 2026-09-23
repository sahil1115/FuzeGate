package dev.fuzegate.contracts.model;

/**
 * Caller idempotency key, scoped by tenant and action identity.
 *
 * @param value exact identifier value
 */
public record IdempotencyKey(String value) implements Identifier {

  public IdempotencyKey {
    Identifier.require(value, LONG, "idempotency_key");
  }

  @Override
  public String toString() {
    return value;
  }
}
