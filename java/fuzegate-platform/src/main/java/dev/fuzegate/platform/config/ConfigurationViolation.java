package dev.fuzegate.platform.config;

/**
 * A rejected configuration rule. Messages must never contain configuration values, because values
 * may be secrets.
 *
 * @param ruleId stable rule identifier, e.g. {@code FG-CFG-DB-PASSWORD}
 * @param message value-free explanation
 */
public record ConfigurationViolation(String ruleId, String message) {

  @Override
  public String toString() {
    return ruleId + ": " + message;
  }
}
