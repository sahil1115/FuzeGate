package dev.fuzegate.contracts.model;

/**
 * Durable effect ledger entry identifier.
 *
 * @param value exact identifier value
 */
public record EffectId(String value) implements Identifier {

  public EffectId {
    Identifier.require(value, STANDARD, "effect_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
