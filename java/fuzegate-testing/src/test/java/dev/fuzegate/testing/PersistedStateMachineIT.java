package dev.fuzegate.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.action.ActionStateMachine;
import dev.fuzegate.domain.task.TaskLifecycle;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The persisted state-machine specification (migration V2) equals the Java rules, and database
 * triggers enforce transitions, generation increments, write-once task bindings and append-only
 * history even for the owning role. Real PostgreSQL via Testcontainers.
 */
@Tag("AT-INTENT-01")
@Tag("AT-TASK-10")
@Tag("AT-TASK-14")
class PersistedStateMachineIT {

  private static final String CHECK_VIOLATION = "23514";
  private static final String INSUFFICIENT_PRIVILEGE = "42501";

  private final PostgresFixture db = PostgresFixture.shared();

  private Connection owner() throws SQLException {
    return db.connect(DbRole.MIGRATOR, PostgresFixture.DATABASE);
  }

  private static Set<String> rows(Connection c, String sql) throws SQLException {
    Set<String> result = new HashSet<>();
    try (Statement s = c.createStatement();
        ResultSet r = s.executeQuery(sql)) {
      int columns = r.getMetaData().getColumnCount();
      while (r.next()) {
        StringBuilder row = new StringBuilder();
        for (int i = 1; i <= columns; i++) {
          row.append(r.getString(i)).append('|');
        }
        result.add(row.toString());
      }
    }
    return result;
  }

  @Test
  void persistedActionTransitionsEqualTheJavaStateMachine() throws SQLException {
    Set<String> java = new HashSet<>();
    ActionStateMachine.TRANSITIONS.forEach(
        t ->
            t.actors()
                .forEach(
                    a ->
                        java.add(
                            t.from()
                                + "|"
                                + t.to()
                                + "|"
                                + a
                                + "|"
                                + t.guard()
                                + "|"
                                + t.reservation()
                                + "|")));
    try (Connection c = owner()) {
      assertThat(
              rows(
                  c,
                  "select from_state, to_state, actor, guard, reservation_effect from fuzegate.action_state_transitions"))
          .isEqualTo(java);
    }
  }

  @Test
  void persistedTaskTransitionsEqualTheJavaLifecycleRules() throws SQLException {
    Set<String> java = new HashSet<>();
    TaskLifecycle.RULES.forEach(
        r ->
            java.add(
                r.from().map(Enum::name).orElse("NONE")
                    + "|"
                    + r.to()
                    + "|"
                    + r.actor()
                    + "|"
                    + r.requirement()
                    + "|"));
    try (Connection c = owner()) {
      assertThat(
              rows(
                  c,
                  "select from_state, to_state, actor, requirement from fuzegate.task_lifecycle_transitions"))
          .isEqualTo(java);
    }
  }

  /** Inserts the sample contract under a fresh task id and returns that id. */
  private static String insertTask(Connection c) throws SQLException {
    String taskId = "task-it-" + UUID.randomUUID();
    TaskContract contract = SampleContracts.taskContract();
    try (PreparedStatement version =
            c.prepareStatement(
                "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id, contract_digest,"
                    + " schema_version, environment, canonical_body) values (?, 1, ?, ?, ?, 'SANDBOX', ?)");
        PreparedStatement task =
            c.prepareStatement(
                "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
                    + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)")) {
      version.setString(1, taskId);
      version.setString(2, contract.tenant().value());
      version.setString(3, contract.contractDigest().value());
      version.setString(4, TaskContract.SCHEMA_VERSION);
      version.setBytes(5, CanonicalJson.bytes(contract.toJson()));
      version.executeUpdate();
      task.setString(1, taskId);
      task.setString(2, contract.tenant().value());
      task.setString(3, taskId);
      task.executeUpdate();
    }
    return taskId;
  }

  private static void exec(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      s.executeUpdate();
    }
  }

  private static void rejected(String sqlState, Connection c, String sql, Object... args) {
    assertThatThrownBy(() -> exec(c, sql, args))
        .isInstanceOf(SQLException.class)
        .extracting(e -> ((SQLException) e).getSQLState())
        .isEqualTo(sqlState);
  }

  @Test
  void storedContractBytesRoundTripToTheSameDigest() throws SQLException {
    try (Connection c = owner()) {
      String taskId = insertTask(c);
      try (PreparedStatement s =
          c.prepareStatement(
              "select contract_digest, canonical_body from fuzegate.task_contract_versions where task_id = ?")) {
        s.setString(1, taskId);
        try (ResultSet r = s.executeQuery()) {
          assertThat(r.next()).isTrue();
          TaskContract decoded =
              Contracts.parseTrusted(r.getBytes(2), TaskContract.SCHEMA, TaskContract::fromFields);
          assertThat(decoded.contractDigest().value()).isEqualTo(r.getString(1));
        }
      }
      rejected(
          INSUFFICIENT_PRIVILEGE,
          c,
          "update fuzegate.task_contract_versions set environment = 'PRODUCTION' where task_id = ?",
          taskId);
      rejected(
          INSUFFICIENT_PRIVILEGE,
          c,
          "delete from fuzegate.task_contract_versions where task_id = ?",
          taskId);
    }
  }

  @Test
  void taskTriggersEnforceLifecycleAndGeneration() throws SQLException {
    try (Connection c = owner()) {
      String taskId = insertTask(c);
      String update =
          "update fuzegate.tasks set lifecycle_state = ?, lifecycle_generation = ? where task_id = ?";
      rejected(CHECK_VIOLATION, c, update, "COMPLETED", 2L, taskId);
      rejected(CHECK_VIOLATION, c, update, "ACTIVE", 3L, taskId);
      rejected(CHECK_VIOLATION, c, update, "DRAFT", 2L, taskId);
      exec(c, update, "ACTIVE", 2L, taskId);
      exec(c, update, "PAUSED", 3L, taskId);
      exec(c, update, "REVOKED", 4L, taskId);
      rejected(CHECK_VIOLATION, c, update, "ACTIVE", 5L, taskId);
      rejected(
          CHECK_VIOLATION,
          c,
          "update fuzegate.tasks set tenant_id = 'tenant-other' where task_id = ?",
          taskId);
      rejected(INSUFFICIENT_PRIVILEGE, c, "delete from fuzegate.tasks where task_id = ?", taskId);
      rejected(
          CHECK_VIOLATION,
          c,
          "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
              + " lifecycle_state, lifecycle_generation) values (?, 'tenant-acme', ?, 1, 'ACTIVE', 1)",
          taskId + "x",
          taskId + "x");
    }
  }

  @Test
  void lifecycleEventsEnforceActorPermissions() throws SQLException {
    try (Connection c = owner()) {
      String taskId = insertTask(c);
      String insert =
          "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id, contract_version, from_state,"
              + " to_state, from_generation, to_generation, actor_type, actor_id, reason_code, occurred_at,"
              + " canonical_body) values (?, 'tenant-acme', ?, 1, ?, ?, ?, ?, ?, 'actor-1', 'TEST', now(), '\\x00')";
      exec(c, insert, "evt-" + UUID.randomUUID(), taskId, null, "DRAFT", 0L, 1L, "MODEL");
      rejected(
          INSUFFICIENT_PRIVILEGE,
          c,
          insert,
          "evt-" + UUID.randomUUID(),
          taskId,
          "DRAFT",
          "ACTIVE",
          1L,
          2L,
          "AGENT");
      rejected(
          INSUFFICIENT_PRIVILEGE,
          c,
          insert,
          "evt-" + UUID.randomUUID(),
          taskId,
          "DRAFT",
          "ACTIVE",
          1L,
          2L,
          "MODEL");
      rejected(
          INSUFFICIENT_PRIVILEGE,
          c,
          insert,
          "evt-" + UUID.randomUUID(),
          taskId,
          "COMPLETED",
          "ACTIVE",
          1L,
          2L,
          "AUTHORIZED_HUMAN");
      exec(
          c,
          insert,
          "evt-" + UUID.randomUUID(),
          taskId,
          "DRAFT",
          "ACTIVE",
          1L,
          2L,
          "AUTHORIZED_HUMAN");
      rejected(
          CHECK_VIOLATION,
          c,
          insert,
          "evt-" + UUID.randomUUID(),
          taskId,
          "ACTIVE",
          "PAUSED",
          2L,
          4L,
          "SUPERVISOR");
    }
  }

  @Test
  void actionTriggersEnforceTheStateMachineAndTaskBinding() throws SQLException {
    try (Connection c = owner()) {
      String taskId = insertTask(c);
      String actionId = "act-it-" + UUID.randomUUID();
      String digest = SampleContracts.ZERO_DIGEST.value();
      String contractDigest = SampleContracts.taskContract().contractDigest().value();
      exec(
          c,
          "insert into fuzegate.actions (action_id, tenant_id, operation, request_id, idempotency_key, request_digest, state)"
              + " values (?, 'tenant-acme', 'refund.create', 'req-1', ?, ?, 'PROPOSED')",
          actionId,
          "idem-" + actionId,
          digest);
      String move =
          "update fuzegate.actions set state = ?, state_version = state_version + 1 where action_id = ?";
      // Beyond PROPOSED an action must be resolved and bound to a trusted task version.
      rejected(CHECK_VIOLATION, c, move, "VALIDATED", actionId);
      exec(
          c,
          "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = 1, contract_digest = ?,"
              + " lifecycle_generation = 2 where action_id = ?",
          digest,
          taskId,
          contractDigest,
          actionId);
      rejected(CHECK_VIOLATION, c, move, "SUCCEEDED", actionId);
      rejected(CHECK_VIOLATION, c, move, "DISPATCHING", actionId);
      for (String state :
          new String[] {
            "VALIDATED", "READY", "RESERVED", "INTENT_COMMITTED", "DISPATCHING", "UNKNOWN"
          }) {
        exec(c, move, state, actionId);
      }
      rejected(CHECK_VIOLATION, c, move, "FAILED_NO_EFFECT", actionId);
      rejected(CHECK_VIOLATION, c, move, "CANCELLED", actionId);
      rejected(
          CHECK_VIOLATION,
          c,
          "update fuzegate.actions set task_id = ? where action_id = ?",
          taskId + "-other",
          actionId);
      rejected(
          CHECK_VIOLATION,
          c,
          "update fuzegate.actions set state = 'RECONCILED' where action_id = ?",
          actionId);
      exec(c, move, "RECONCILED", actionId);
      rejected(CHECK_VIOLATION, c, move, "SUCCEEDED", actionId);
      rejected(
          INSUFFICIENT_PRIVILEGE, c, "delete from fuzegate.actions where action_id = ?", actionId);
    }
  }

  @Test
  void runtimeRolesHaveNoPrivilegesOnPhaseTwoTables() throws SQLException {
    for (DbRole role : new DbRole[] {DbRole.BROKER, DbRole.EXECUTOR, DbRole.SUPERVISOR}) {
      try (Connection c = db.connect(role, PostgresFixture.DATABASE);
          Statement s = c.createStatement()) {
        for (String table :
            new String[] {
              "tasks", "task_contract_versions", "actions", "approval_grants", "reservations"
            }) {
          assertThatThrownBy(() -> s.executeQuery("select 1 from fuzegate." + table))
              .as(role + " " + table)
              .isInstanceOf(SQLException.class)
              .extracting(e -> ((SQLException) e).getSQLState())
              .isEqualTo(INSUFFICIENT_PRIVILEGE);
        }
      }
    }
  }
}
