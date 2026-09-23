package dev.fuzegate.platform.health;

import dev.fuzegate.platform.schema.RequiredSchema;
import javax.sql.DataSource;
import org.springframework.boot.health.contributor.AbstractHealthIndicator;
import org.springframework.boot.health.contributor.Health;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Readiness contributor: the required Flyway migration has been applied by the migration role and
 * is visible to this service's runtime role. Services never migrate the schema themselves.
 */
public final class SchemaMigrationHealthIndicator extends AbstractHealthIndicator {

  private static final String QUERY =
      "select count(*) from "
          + RequiredSchema.SCHEMA
          + ".flyway_schema_history where success and version = ?";

  private final JdbcTemplate jdbc;

  public SchemaMigrationHealthIndicator(DataSource dataSource) {
    super("Schema migration check failed");
    this.jdbc = new JdbcTemplate(dataSource);
    this.jdbc.setQueryTimeout(2);
  }

  @Override
  protected void doHealthCheck(Health.Builder builder) {
    Integer applied = jdbc.queryForObject(QUERY, Integer.class, RequiredSchema.VERSION);
    if (applied != null && applied > 0) {
      builder.up().withDetail("requiredVersion", RequiredSchema.VERSION);
    } else {
      builder.down().withDetail("requiredVersion", RequiredSchema.VERSION);
    }
  }
}
