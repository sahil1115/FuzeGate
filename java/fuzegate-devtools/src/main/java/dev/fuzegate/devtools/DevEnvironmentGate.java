package dev.fuzegate.devtools;

import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Refuses every development tool outside DEV/CI. The same two switches as the services use: the
 * declared environment ({@code FUZEGATE_ENVIRONMENT}) must be DEV or CI, and the development
 * fixtures switch ({@code FUZEGATE_DEV_SYNTHETIC_FIXTURES_ENABLED}) must be explicitly true. There
 * is no default and no override.
 */
public final class DevEnvironmentGate {

  static final String ENVIRONMENT = "FUZEGATE_ENVIRONMENT";
  static final String FIXTURES_ENABLED = "FUZEGATE_DEV_SYNTHETIC_FIXTURES_ENABLED";
  private static final Set<String> DEVELOPMENT_ENVIRONMENTS = Set.of("DEV", "CI");

  private DevEnvironmentGate() {}

  /** Throws unless the environment explicitly allows development-only tooling. */
  public static void require(Map<String, String> environment) {
    String declared = environment.getOrDefault(ENVIRONMENT, "").strip();
    if (!DEVELOPMENT_ENVIRONMENTS.contains(declared)) {
      throw new IllegalStateException(
          "FG-DEV-REFUSED: development tools run only when "
              + ENVIRONMENT
              + " is DEV or CI; production task creation and activation stay disabled");
    }
    String enabled = environment.getOrDefault(FIXTURES_ENABLED, "").strip();
    if (!"true".equals(enabled.toLowerCase(Locale.ROOT))) {
      throw new IllegalStateException(
          "FG-DEV-REFUSED: " + FIXTURES_ENABLED + " must be explicitly true");
    }
  }
}
