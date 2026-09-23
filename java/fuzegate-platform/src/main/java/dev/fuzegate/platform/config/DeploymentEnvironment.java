package dev.fuzegate.platform.config;

/**
 * Declared deployment environment. There is no default: every FuzeGate service must be told where
 * it runs, and development-only features are refused outside {@link #DEV} and {@link #CI}.
 */
public enum DeploymentEnvironment {
  /** Local functional environment (ENV-LOCAL). Never proves containment. */
  DEV,
  /** Automated test runs in CI. */
  CI,
  /** Declared contained pilot deployment. */
  PILOT,
  /** Production deployment. */
  PRODUCTION;

  /** Returns whether development-only features (synthetic fixtures, simulated identity) may run. */
  public boolean allowsDevelopmentOnlyFeatures() {
    return this == DEV || this == CI;
  }
}
