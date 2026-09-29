package dev.fuzegate.policy.decision;

import dev.fuzegate.contracts.schema.WireEnum;

/**
 * Aggregated level of trusted risk signals (INV-12). Levels only tighten a decision: ELEVATED and
 * HIGH add approval obligations, BLOCK denies. NONE, a low score or a missing classifier never adds
 * permission.
 */
public enum RiskLevel implements WireEnum {
  NONE,
  ELEVATED,
  HIGH,
  BLOCK;

  public RiskLevel max(RiskLevel other) {
    return compareTo(other) >= 0 ? this : other;
  }
}
