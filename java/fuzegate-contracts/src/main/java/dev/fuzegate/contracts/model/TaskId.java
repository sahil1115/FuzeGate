package dev.fuzegate.contracts.model;

/**
 * Task identifier. In caller input it is only a lookup hint (task_ref).
 *
 * @param value exact identifier value
 */
public record TaskId(String value) implements Identifier {

  public TaskId {
    Identifier.require(value, STANDARD, "task_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
