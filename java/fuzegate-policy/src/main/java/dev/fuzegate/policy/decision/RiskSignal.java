package dev.fuzegate.policy.decision;

import dev.fuzegate.contracts.model.Checks;

/**
 * A trusted risk signal produced by a Java-owned component (a classifier's output only after Java
 * accepted it). Signals can only tighten a decision (INV-12, TINV-14); the agent cannot supply one.
 *
 * @param source producing component
 * @param level level
 */
public record RiskSignal(String source, RiskLevel level) {
  public RiskSignal {
    Checks.present(source, "source");
    Checks.present(level, "level");
  }
}
