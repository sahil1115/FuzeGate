package dev.fuzegate.migrations;

import java.util.Locale;
import java.util.Set;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;

/**
 * One-shot migration job. Applies Flyway migrations as the migration role. Runtime services never
 * run migrations (ADR-0002). Refuses superuser roles; never prints credentials.
 */
public final class MigrationRunner {

  public static final String SCHEMA = "fuzegate";
  public static final String MIGRATION_ROLE = "fuzegate_migrator";

  static final String ENV_URL = "FUZEGATE_MIGRATION_JDBC_URL";
  static final String ENV_USER = "FUZEGATE_MIGRATION_USER";
  static final String ENV_PASSWORD = "FUZEGATE_MIGRATION_PASSWORD";

  private static final Set<String> FORBIDDEN_ROLES = Set.of("postgres", "fuzegate_admin");

  private MigrationRunner() {}

  /** Applies pending migrations; fails on validation errors, naming errors or superuser roles. */
  public static MigrateResult migrate(String jdbcUrl, String user, String password) {
    if (!jdbcUrl.startsWith("jdbc:postgresql://")) {
      throw new IllegalArgumentException("Migrations require a PostgreSQL JDBC URL");
    }
    if (FORBIDDEN_ROLES.contains(user.toLowerCase(Locale.ROOT))) {
      throw new IllegalArgumentException(
          "Migrations must run as the migration role, not a superuser");
    }
    Flyway flyway =
        Flyway.configure()
            .dataSource(jdbcUrl, user, password)
            .schemas(SCHEMA)
            .defaultSchema(SCHEMA)
            .createSchemas(false)
            .locations("classpath:db/migration")
            .validateMigrationNaming(true)
            .validateOnMigrate(true)
            .outOfOrder(false)
            .cleanDisabled(true)
            .load();
    return flyway.migrate();
  }

  public static void main(String[] args) {
    String url = requireEnv(ENV_URL);
    String user = requireEnv(ENV_USER);
    String password = requireEnv(ENV_PASSWORD);
    MigrateResult result = migrate(url, user, password);
    System.out.printf(
        Locale.ROOT,
        "fuzegate-migrations: success=%s executed=%d target=%s schema=%s%n",
        result.success,
        result.migrationsExecuted,
        result.targetSchemaVersion,
        SCHEMA);
    if (!result.success) {
      System.exit(1);
    }
  }

  private static String requireEnv(String name) {
    String value = System.getenv(name);
    if (value == null || value.isBlank()) {
      System.err.println("fuzegate-migrations: required environment variable missing: " + name);
      System.exit(2);
    }
    return value;
  }
}
