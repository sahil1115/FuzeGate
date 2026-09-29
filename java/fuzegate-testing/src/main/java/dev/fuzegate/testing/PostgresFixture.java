package dev.fuzegate.testing;

import dev.fuzegate.migrations.MigrationRunner;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * A disposable real PostgreSQL instance shared by the tests in one JVM. It is bootstrapped exactly
 * like the Compose database: bootstrap roles first, then migrations as the migration role. No
 * H2/SQLite substitute exists, and no mock is used when Docker is unavailable: the tests fail.
 */
public final class PostgresFixture {

  /** {@code postgres:18.6-bookworm}, pinned by manifest-list digest (ADR-0001, 2026-09-23). */
  public static final String IMAGE =
      "postgres@sha256:3725f4e2499eef5134592b3b4ab79a543ed7f8e533b05b5b637af926630f6650";

  public static final String DATABASE = "fuzegate";

  /** A database with bootstrap roles but no migrations, for negative readiness tests. */
  public static final String UNMIGRATED_DATABASE = "fuzegate_unmigrated";

  /** Connection slots reserved for the supervisor's kill path (ADR-0016). */
  public static final int RESERVED = 4;

  private static final String ADMIN_USER = "fuzegate_admin";
  private static final int POSTGRES_PORT = 5432;

  private static PostgresFixture shared;

  private final PostgreSQLContainer container;
  private final String adminPassword;
  private final Map<DbRole, String> passwords;

  private PostgresFixture() {
    this.adminPassword = TestSecrets.randomSecret();
    this.container =
        new PostgreSQLContainer(DockerImageName.parse(IMAGE).asCompatibleSubstituteFor("postgres"))
            .withDatabaseName(DATABASE)
            .withUsername(ADMIN_USER)
            .withPassword(adminPassword)
            // Phase 11: slots kept back for the supervisor (pg_use_reserved_connections), as in
            // every deployment profile.
            .withCommand("postgres", "-c", "fsync=off", "-c", "reserved_connections=" + RESERVED);
    this.container.start();

    Map<DbRole, String> generated = new EnumMap<>(DbRole.class);
    for (DbRole role : DbRole.values()) {
      generated.put(role, TestSecrets.randomSecret());
    }
    this.passwords = Collections.unmodifiableMap(generated);

    String rolesSql = classpathText("db/bootstrap/roles.sql");
    try (Connection admin = adminConnection(DATABASE);
        Statement statement = admin.createStatement()) {
      statement.execute(rolesSql);
      for (DbRole role : DbRole.values()) {
        statement.execute(
            "ALTER ROLE " + role.roleName() + " PASSWORD '" + passwords.get(role) + "'");
      }
      statement.execute("CREATE DATABASE " + UNMIGRATED_DATABASE);
    } catch (SQLException e) {
      throw new IllegalStateException("PostgreSQL bootstrap failed", e);
    }
    try (Connection admin = adminConnection(UNMIGRATED_DATABASE);
        Statement statement = admin.createStatement()) {
      statement.execute(rolesSql);
    } catch (SQLException e) {
      throw new IllegalStateException("PostgreSQL bootstrap of unmigrated database failed", e);
    }

    MigrationRunner.migrate(
        jdbcUrl(DATABASE), DbRole.MIGRATOR.roleName(), passwords.get(DbRole.MIGRATOR));
  }

  /** Returns the JVM-wide fixture, starting and migrating it on first use. */
  public static synchronized PostgresFixture shared() {
    if (shared == null) {
      shared = new PostgresFixture();
    }
    return shared;
  }

  public String jdbcUrl(String database) {
    return "jdbc:postgresql://"
        + container.getHost()
        + ":"
        + container.getMappedPort(POSTGRES_PORT)
        + "/"
        + database;
  }

  public String password(DbRole role) {
    return passwords.get(role);
  }

  /** Database of the synthetic provider (test fixture), owned by its own role. */
  public static final String PROVIDER_DATABASE = "fuzegate_provider";

  public static final String PROVIDER_ROLE = "provider_app";

  private String providerPassword;

  /**
   * Creates the synthetic provider's separate database and role on first use. FuzeGate roles have
   * no CONNECT privilege on it, and the provider role has none on the FuzeGate database.
   */
  public synchronized String providerPassword() {
    if (providerPassword == null) {
      String password = TestSecrets.randomSecret();
      try (Connection admin = adminConnection(DATABASE);
          Statement statement = admin.createStatement()) {
        statement.execute(
            "CREATE ROLE "
                + PROVIDER_ROLE
                + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
                + " PASSWORD '"
                + password
                + "'");
        statement.execute("CREATE DATABASE " + PROVIDER_DATABASE + " OWNER " + PROVIDER_ROLE);
      } catch (SQLException e) {
        throw new IllegalStateException("provider database bootstrap failed", e);
      }
      try (Connection admin = adminConnection(PROVIDER_DATABASE);
          Statement statement = admin.createStatement()) {
        statement.execute("REVOKE ALL ON DATABASE " + PROVIDER_DATABASE + " FROM PUBLIC");
        statement.execute(
            "GRANT CONNECT ON DATABASE " + PROVIDER_DATABASE + " TO " + PROVIDER_ROLE);
        statement.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC");
        statement.execute("CREATE SCHEMA provider AUTHORIZATION " + PROVIDER_ROLE);
      } catch (SQLException e) {
        throw new IllegalStateException("provider schema bootstrap failed", e);
      }
      providerPassword = password;
    }
    return providerPassword;
  }

  private final java.util.Set<String> extraDatabases = new java.util.HashSet<>();

  /**
   * An additional, fully migrated database with the same roles, for tests that need state (such as
   * the policy activation ledger) isolated from the shared database.
   */
  public synchronized String migratedDatabase(String name) {
    if (!name.matches("fuzegate_[a-z0-9_]{1,40}")) {
      throw new IllegalArgumentException("test database name");
    }
    if (extraDatabases.add(name)) {
      try (Connection admin = adminConnection(DATABASE);
          Statement statement = admin.createStatement()) {
        statement.execute("CREATE DATABASE " + name);
      } catch (SQLException e) {
        throw new IllegalStateException("could not create a test database", e);
      }
      try (Connection admin = adminConnection(name);
          Statement statement = admin.createStatement()) {
        statement.execute(classpathText("db/bootstrap/roles.sql"));
      } catch (SQLException e) {
        throw new IllegalStateException("PostgreSQL bootstrap of a test database failed", e);
      }
      MigrationRunner.migrate(
          jdbcUrl(name), DbRole.MIGRATOR.roleName(), passwords.get(DbRole.MIGRATOR));
    }
    return name;
  }

  /** Opens a connection as the given runtime or migration role. */
  public Connection connect(DbRole role, String database) throws SQLException {
    return DriverManager.getConnection(jdbcUrl(database), role.roleName(), passwords.get(role));
  }

  /**
   * TEST-ONLY administration of the disposable server (for example, refusing one role's logins to
   * simulate a lost database path). Never used by a service.
   */
  public void administer(String sql) throws SQLException {
    try (Connection admin = adminConnection(DATABASE);
        Statement statement = admin.createStatement()) {
      statement.execute(sql);
    }
  }

  /**
   * TEST-ONLY backup of one disposable database (Phase 17 restore fencing): a custom-format {@code
   * pg_dump --create} inside the container, kept there under {@code label}.
   */
  public void backup(String database, String label) {
    checkNames(database, label);
    exec("pg_dump", "-U", ADMIN_USER, "-Fc", "--create", "-d", database, "-f", dumpPath(label));
  }

  /**
   * TEST-ONLY restore: terminates the database's sessions, drops it and restores it from the dump
   * taken by {@link #backup} (roles are cluster-wide and survive; database grants come back with
   * {@code --create}). Everything written after the backup is gone, as after a real restore.
   */
  public void restore(String database, String label) throws SQLException {
    checkNames(database, label);
    try (Connection admin = adminConnection("postgres");
        Statement statement = admin.createStatement()) {
      statement.execute("DROP DATABASE " + database + " WITH (FORCE)");
    }
    exec("pg_restore", "-U", ADMIN_USER, "--create", "-d", "postgres", dumpPath(label));
  }

  private static void checkNames(String database, String label) {
    if (!database.matches("fuzegate_[a-z0-9_]{1,40}") || !label.matches("[a-z0-9_]{1,40}")) {
      throw new IllegalArgumentException("test database or backup name");
    }
  }

  private static String dumpPath(String label) {
    return "/tmp/fuzegate-backup-" + label + ".dump";
  }

  private void exec(String... command) {
    try {
      org.testcontainers.containers.Container.ExecResult result =
          container.execInContainer(command);
      if (result.getExitCode() != 0) {
        throw new IllegalStateException(command[0] + " failed: " + result.getStderr());
      }
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  private Connection adminConnection(String database) throws SQLException {
    return DriverManager.getConnection(jdbcUrl(database), ADMIN_USER, adminPassword);
  }

  private static String classpathText(String resource) {
    try (InputStream in = PostgresFixture.class.getClassLoader().getResourceAsStream(resource)) {
      if (in == null) {
        throw new IllegalStateException("Missing classpath resource " + resource);
      }
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
