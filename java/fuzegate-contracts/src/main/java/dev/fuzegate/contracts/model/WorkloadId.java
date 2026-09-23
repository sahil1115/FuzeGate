package dev.fuzegate.contracts.model;

/**
 * Agent workload identity; derived from verified workload credentials.
 *
 * @param value exact identifier value
 */
public record WorkloadId(String value) implements Identifier {

  public WorkloadId {
    Identifier.require(value, STANDARD, "workload_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
