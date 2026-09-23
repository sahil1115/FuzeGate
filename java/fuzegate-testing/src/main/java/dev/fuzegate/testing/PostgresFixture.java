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
            .withPassword(adminPassword);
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

  /** Opens a connection as the given runtime or migration role. */
  public Connection connect(DbRole role, String database) throws SQLException {
    return DriverManager.getConnection(jdbcUrl(database), role.roleName(), passwords.get(role));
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
