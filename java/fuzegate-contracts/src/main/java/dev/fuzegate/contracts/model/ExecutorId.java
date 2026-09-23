package dev.fuzegate.contracts.model;

/**
 * Trusted executor identity.
 *
 * @param value exact identifier value
 */
public record ExecutorId(String value) implements Identifier {

  public ExecutorId {
    Identifier.require(value, STANDARD, "executor_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
