package dev.fuzegate.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.migrations.MigrationRunner;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.flywaydb.core.api.output.MigrateResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** Migrations apply on real PostgreSQL and runtime roles cannot change the schema (ADR-0002). */
class MigrationsIT {

  private static final String INSUFFICIENT_PRIVILEGE = "42501";

  private final PostgresFixture db = PostgresFixture.shared();

  @Test
  void baselineMigrationIsAppliedAndRecorded() throws SQLException {
    try (Connection migrator = db.connect(DbRole.MIGRATOR, PostgresFixture.DATABASE);
        Statement statement = migrator.createStatement();
        ResultSet rows =
            statement.executeQuery(
                "select version, success from fuzegate.flyway_schema_history"
                    + " where version is not null order by installed_rank")) {
      assertThat(rows.next()).isTrue();
      assertThat(rows.getString("version")).isEqualTo("1");
      assertThat(rows.getBoolean("success")).isTrue();
    }
  }

  @Test
  void rerunningMigrationsIsANoOp() {
    MigrateResult result =
        MigrationRunner.migrate(
            db.jdbcUrl(PostgresFixture.DATABASE),
            DbRole.MIGRATOR.roleName(),
            db.password(DbRole.MIGRATOR));
    assertThat(result.success).isTrue();
    assertThat(result.migrationsExecuted).isZero();
  }

  @Test
  void migrationRunnerRefusesSuperuserRoles() {
    assertThatThrownBy(
            () ->
                MigrationRunner.migrate(
                    db.jdbcUrl(PostgresFixture.DATABASE), "fuzegate_admin", "irrelevant"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @ParameterizedTest
  @EnumSource(
      value = DbRole.class,
      names = {"BROKER", "EXECUTOR", "SUPERVISOR"})
  void runtimeRolesCanReadMigrationHistoryButCannotCreateObjects(DbRole role) throws SQLException {
    try (Connection connection = db.connect(role, PostgresFixture.DATABASE);
        Statement statement = connection.createStatement()) {
      try (ResultSet rows =
          statement.executeQuery("select count(*) from fuzegate.flyway_schema_history")) {
        assertThat(rows.next()).isTrue();
        assertThat(rows.getInt(1)).isPositive();
      }
      assertThatThrownBy(() -> statement.execute("create table fuzegate.intruder(id int)"))
          .isInstanceOf(SQLException.class)
          .extracting(e -> ((SQLException) e).getSQLState())
          .isEqualTo(INSUFFICIENT_PRIVILEGE);
      assertThatThrownBy(() -> statement.execute("create table public.intruder(id int)"))
          .isInstanceOf(SQLException.class)
          .extracting(e -> ((SQLException) e).getSQLState())
          .isEqualTo(INSUFFICIENT_PRIVILEGE);
      assertThatThrownBy(() -> statement.execute("delete from fuzegate.flyway_schema_history"))
          .isInstanceOf(SQLException.class)
          .extracting(e -> ((SQLException) e).getSQLState())
          .isEqualTo(INSUFFICIENT_PRIVILEGE);
    }
  }

  @ParameterizedTest
  @EnumSource(DbRole.class)
  void noApplicationRoleIsSuperuserOrCanCreateRoles(DbRole role) throws SQLException {
    try (Connection connection = db.connect(role, PostgresFixture.DATABASE);
        Statement statement = connection.createStatement();
        ResultSet rows =
            statement.executeQuery(
                "select rolsuper, rolcreaterole, rolcreatedb, rolbypassrls from pg_roles"
                    + " where rolname = current_user")) {
      assertThat(rows.next()).isTrue();
      assertThat(rows.getBoolean("rolsuper")).isFalse();
      assertThat(rows.getBoolean("rolcreaterole")).isFalse();
      assertThat(rows.getBoolean("rolcreatedb")).isFalse();
      assertThat(rows.getBoolean("rolbypassrls")).isFalse();
    }
  }
}
