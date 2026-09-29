package dev.fuzegate.platform.schema;

/** The database schema version this build of the trusted services requires. */
public final class RequiredSchema {

  /** PostgreSQL schema owned by the migration role. */
  public static final String SCHEMA = "fuzegate";

  /** Flyway version that must be applied before a service reports readiness. */
  public static final String VERSION = "17";

  private RequiredSchema() {}
}
