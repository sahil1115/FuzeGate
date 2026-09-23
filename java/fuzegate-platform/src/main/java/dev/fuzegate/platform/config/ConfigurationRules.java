package dev.fuzegate.platform.config;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/**
 * Pure startup configuration rules for trusted FuzeGate services. Every rule fails closed and
 * reports only rule IDs and value-free messages.
 */
public final class ConfigurationRules {

  public static final String ENVIRONMENT = "fuzegate.environment";
  public static final String DEV_SYNTHETIC_FIXTURES = "fuzegate.dev.synthetic-fixtures-enabled";
  public static final String DATASOURCE_URL = "spring.datasource.url";
  public static final String DATASOURCE_USERNAME = "spring.datasource.username";
  public static final String DATASOURCE_PASSWORD = "spring.datasource.password";

  /** Generated development secrets are 43 characters; anything shorter is treated as weak. */
  public static final int MIN_PASSWORD_LENGTH = 24;

  /** Roles a runtime service must never use: bootstrap superusers and the migration role. */
  static final Set<String> PRIVILEGED_DATABASE_ROLES =
      Set.of("postgres", "fuzegate_admin", "fuzegate_migrator");

  private static final List<String> PLACEHOLDER_MARKERS =
      List.of("change", "placeholder", "generate", "example", "password", "secret");

  private ConfigurationRules() {}

  /**
   * Checks the configuration visible through {@code property}.
   *
   * @param property lookup of a (relaxed-bound) property value
   * @return violations; empty when the configuration is acceptable
   */
  public static List<ConfigurationViolation> check(Function<String, Optional<String>> property) {
    List<ConfigurationViolation> violations = new ArrayList<>();

    Optional<DeploymentEnvironment> environment = parseEnvironment(property.apply(ENVIRONMENT));
    if (environment.isEmpty()) {
      violations.add(
          new ConfigurationViolation(
              "FG-CFG-ENVIRONMENT",
              ENVIRONMENT
                  + " is required and must be one of "
                  + Arrays.toString(DeploymentEnvironment.values())));
    }

    boolean devFixtures = isTrue(property.apply(DEV_SYNTHETIC_FIXTURES));
    if (devFixtures && environment.map(e -> !e.allowsDevelopmentOnlyFeatures()).orElse(true)) {
      violations.add(
          new ConfigurationViolation(
              "FG-CFG-DEV-FEATURE",
              DEV_SYNTHETIC_FIXTURES + " is only permitted when " + ENVIRONMENT + " is DEV or CI"));
    }

    Optional<String> url = property.apply(DATASOURCE_URL).map(String::strip);
    if (url.isEmpty() || !url.get().startsWith("jdbc:postgresql://")) {
      violations.add(
          new ConfigurationViolation(
              "FG-CFG-DB-URL",
              DATASOURCE_URL + " must be a PostgreSQL JDBC URL (jdbc:postgresql://...)"));
    }

    Optional<String> username = property.apply(DATASOURCE_USERNAME).map(String::strip);
    if (username.isEmpty()
        || username.get().isEmpty()
        || PRIVILEGED_DATABASE_ROLES.contains(username.get().toLowerCase(Locale.ROOT))) {
      violations.add(
          new ConfigurationViolation(
              "FG-CFG-DB-ROLE",
              DATASOURCE_USERNAME
                  + " must be the component's own runtime role, never a superuser or the"
                  + " migration role"));
    }

    Optional<String> password = property.apply(DATASOURCE_PASSWORD);
    if (password.isEmpty() || isWeakOrPlaceholder(password.get(), username.orElse(""))) {
      violations.add(
          new ConfigurationViolation(
              "FG-CFG-DB-PASSWORD",
              DATASOURCE_PASSWORD
                  + " is missing, a placeholder or weaker than "
                  + MIN_PASSWORD_LENGTH
                  + " characters; generate local values with `python scripts/dev.py secrets`"));
    }

    return List.copyOf(violations);
  }

  static Optional<DeploymentEnvironment> parseEnvironment(Optional<String> raw) {
    if (raw.isEmpty()) {
      return Optional.empty();
    }
    String value = raw.get().strip();
    for (DeploymentEnvironment candidate : DeploymentEnvironment.values()) {
      if (candidate.name().equals(value)) {
        return Optional.of(candidate);
      }
    }
    return Optional.empty();
  }

  private static boolean isTrue(Optional<String> raw) {
    return raw.map(String::strip).map("true"::equalsIgnoreCase).orElse(false);
  }

  private static boolean isWeakOrPlaceholder(String password, String username) {
    if (password.isBlank() || password.length() < MIN_PASSWORD_LENGTH) {
      return true;
    }
    if (password.startsWith("__") || password.startsWith("<") || password.equals(username)) {
      return true;
    }
    String lower = password.toLowerCase(Locale.ROOT);
    return PLACEHOLDER_MARKERS.stream().anyMatch(lower::contains);
  }
}
