package dev.fuzegate.policy.decision;

import dev.fuzegate.contracts.model.Operation;
import java.util.EnumSet;
import java.util.Set;

/**
 * Principal, workload and delegation authority from trusted registries (TINV-02). The initiating
 * principal must be active and hold the operation; the workload must be registered for it; the
 * delegation chain must be empty in the pilot (INV-09).
 *
 * @param principalActive whether the initiating principal is active
 * @param principalOperations operations the principal may have agents perform
 * @param workloadOperations operations the workload is registered for
 * @param delegationDepth length of the delegation chain (always 0 for direct runs)
 */
public record Authority(
    boolean principalActive,
    Set<Operation> principalOperations,
    Set<Operation> workloadOperations,
    int delegationDepth) {

  public Authority {
    principalOperations =
        principalOperations.isEmpty() ? Set.of() : Set.copyOf(EnumSet.copyOf(principalOperations));
    workloadOperations =
        workloadOperations.isEmpty() ? Set.of() : Set.copyOf(EnumSet.copyOf(workloadOperations));
    if (delegationDepth < 0) {
      throw new IllegalArgumentException("delegation depth");
    }
  }

  /** No authority at all: what a missing registry row means. */
  public static final Authority NONE = new Authority(false, Set.of(), Set.of(), 0);
}
