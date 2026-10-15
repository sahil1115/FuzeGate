package dev.fuzegate.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.task.TaskContract;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Database rules of the V5 idempotency records, checked directly (defence in depth under the Java
 * store): records match their new PROPOSED action, are immutable, carry database-clock deadlines
 * within the retention bound, are removed only after expiry with a certain outcome, and every
 * execution intent must reuse the action's stored downstream key. Runs in its own database, because
 * one test back-dates a record with the migration role.
 */
@Tag("AT-RECON-01")
@Tag("INV-08")
class IdempotencyRecordsIT {

  private static final String CHECK_VIOLATION = "23514";
  private static final String UNIQUE_VIOLATION = "23505";
  private static final String INSUFFICIENT_PRIVILEGE = "42501";
  private static final String DIGEST = SampleContracts.ZERO_DIGEST.value();

  private final PostgresFixture db = PostgresFixture.shared();
  private final String database = db.migratedDatabase("fuzegate_idempotency");

  private static String key() {
    return "fgk-" + UUID.randomUUID().toString().replace("-", "");
  }

  private static void exec(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      s.execute();
    }
  }

  private static void rejected(String sqlState, Connection c, String sql, Object... args) {
    assertThatThrownBy(() -> exec(c, sql, args))
        .as(sql)
        .isInstanceOf(SQLException.class)
        .extracting(e -> ((SQLException) e).getSQLState())
        .isEqualTo(sqlState);
  }

  private static String action(Connection c, String callerKey) throws SQLException {
    String actionId = "act-it-" + UUID.randomUUID();
    exec(
        c,
        "insert into fuzegate.actions (action_id, tenant_id, operation, request_id,"
            + " idempotency_key, request_digest, state) values (?, 'tenant-acme', 'refund.create',"
            + " 'req-1', ?, ?, 'PROPOSED')",
        actionId,
        callerKey,
        DIGEST);
    return actionId;
  }

  private static final String RECORD =
      "insert into fuzegate.idempotency_records (tenant_id, principal_id, workload_id, operation,"
          + " idempotency_key, request_digest, action_id, downstream_key, created_at,"
          + " resend_deadline, expires_at) values ('tenant-acme', ?, 'wl-a', 'refund.create', ?, ?,"
          + " ?, ?, now(), now() + interval '6 days', now() + interval '8 days')";

  @Test
  void recordsMatchTheirActionAndAreImmutable() throws SQLException {
    try (Connection broker = db.connect(DbRole.BROKER, database)) {
      String callerKey = "idem-" + UUID.randomUUID();
      String actionId = action(broker, callerKey);
      String other = "sha256:" + "1".repeat(64);
      // The record must repeat the action's tenant, operation, caller key and digest.
      rejected(CHECK_VIOLATION, broker, RECORD, "user-1", callerKey, other, actionId, key());
      rejected(CHECK_VIOLATION, broker, RECORD, "user-1", "idem-other", DIGEST, actionId, key());
      String downstream = key();
      exec(broker, RECORD, "user-1", callerKey, DIGEST, actionId, downstream);
      // One record per action and one action per downstream key; the broker cannot change them.
      rejected(UNIQUE_VIOLATION, broker, RECORD, "user-2", callerKey, DIGEST, actionId, key());
      String second = action(broker, callerKey);
      rejected(UNIQUE_VIOLATION, broker, RECORD, "user-3", callerKey, DIGEST, second, downstream);
      rejected(
          INSUFFICIENT_PRIVILEGE,
          broker,
          "update fuzegate.idempotency_records set downstream_key = ? where action_id = ?",
          key(),
          actionId);
    }
    try (Connection owner = db.connect(DbRole.MIGRATOR, database)) {
      // Even the owning role cannot rewrite a record, or remove it before expiry.
      rejected(
          INSUFFICIENT_PRIVILEGE,
          owner,
          "update fuzegate.idempotency_records set downstream_key = downstream_key");
      rejected(INSUFFICIENT_PRIVILEGE, owner, "delete from fuzegate.idempotency_records");
    }
  }

  @Test
  void deadlinesComeFromTheDatabaseClockAndRetentionIsBounded() throws SQLException {
    try (Connection broker = db.connect(DbRole.BROKER, database)) {
      String callerKey = "idem-" + UUID.randomUUID();
      String actionId = action(broker, callerKey);
      // A caller-supplied creation time in the past is re-based onto now().
      exec(
          broker,
          "insert into fuzegate.idempotency_records (tenant_id, principal_id, workload_id,"
              + " operation, idempotency_key, request_digest, action_id, downstream_key,"
              + " created_at, resend_deadline, expires_at) values ('tenant-acme', 'user-1',"
              + " 'wl-a', 'refund.create', ?, ?, ?, ?, timestamptz '2000-01-01',"
              + " timestamptz '2000-01-02', timestamptz '2000-01-10')",
          callerKey,
          DIGEST,
          actionId,
          key());
      try (Statement s = broker.createStatement();
          ResultSet rows =
              s.executeQuery(
                  "select created_at > now() - interval '1 minute', expires_at > now()"
                      + " from fuzegate.idempotency_records where action_id = '"
                      + actionId
                      + "'")) {
        assertThat(rows.next()).isTrue();
        assertThat(rows.getBoolean(1)).isTrue();
        assertThat(rows.getBoolean(2)).isTrue();
      }
      // Retention over 35 days or under 24 hours is refused.
      for (String retention : new String[] {"36 days", "12 hours"}) {
        String k = "idem-" + UUID.randomUUID();
        String a = action(broker, k);
        rejected(
            CHECK_VIOLATION,
            broker,
            "insert into fuzegate.idempotency_records (tenant_id, principal_id, workload_id,"
                + " operation, idempotency_key, request_digest, action_id, downstream_key,"
                + " created_at, resend_deadline, expires_at) values ('tenant-acme', 'user-1',"
                + " 'wl-a', 'refund.create', ?, ?, ?, ?, now(), now() + interval '2 hours',"
                + " now() + interval '"
                + retention
                + "')",
            k,
            DIGEST,
            a,
            key());
      }
    }
  }

  @Test
  void purgeRemovesOnlyExpiredRecordsWithACertainOutcome() throws SQLException {
    String fresh;
    String expiredUnknown;
    String expiredDenied;
    try (Connection owner = db.connect(DbRole.MIGRATOR, database)) {
      fresh = action(owner, "idem-" + UUID.randomUUID());
      exec(owner, RECORD, "user-1", callerKeyOf(owner, fresh), DIGEST, fresh, key());
      // Back-date two records (test-only: the migration role suspends the clock trigger).
      expiredUnknown = backdated(owner, "PROPOSED");
      expiredDenied = backdated(owner, "DENIED");
    }
    try (Connection broker = db.connect(DbRole.BROKER, database)) {
      rejected(
          INSUFFICIENT_PRIVILEGE,
          broker,
          "delete from fuzegate.idempotency_records where action_id = ?",
          expiredDenied);
      try (Statement s = broker.createStatement();
          ResultSet rows = s.executeQuery("select fuzegate.purge_idempotency_records(100)")) {
        assertThat(rows.next()).isTrue();
        assertThat(rows.getInt(1)).isEqualTo(1);
      }
      assertThat(present(broker, expiredDenied)).isFalse();
      // Not expired, or outcome not certain (still PROPOSED): kept.
      assertThat(present(broker, fresh)).isTrue();
      assertThat(present(broker, expiredUnknown)).isTrue();
    }
  }

  @Test
  void everyExecutionIntentReusesTheStoredDownstreamKey() throws SQLException {
    try (Connection owner = db.connect(DbRole.MIGRATOR, database)) {
      String taskId = task(owner);
      String callerKey = "idem-" + UUID.randomUUID();
      String actionId = action(owner, callerKey);
      String downstream = key();
      exec(owner, RECORD, "user-1", callerKey, DIGEST, actionId, downstream);
      String contractDigest = SampleContracts.taskContract().contractDigest().value();
      // Since V6 a reservation exists only for its RESERVED, task-bound action.
      exec(
          owner,
          "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = 1,"
              + " contract_digest = ?, lifecycle_generation = 1 where action_id = ?",
          DIGEST,
          taskId,
          contractDigest,
          actionId);
      for (String state : new String[] {"VALIDATED", "READY", "RESERVED"}) {
        exec(
            owner,
            "update fuzegate.actions set state = ?, state_version = state_version + 1"
                + " where action_id = ?",
            state,
            actionId);
      }
      String reservation = "res-it-" + UUID.randomUUID();
      // Since V8 an effect's reservation commits only with its side-effect ledger entry and its
      // task and root-lineage recipient lines, so the fixture writes the complete shape.
      for (String dimension : new String[] {"TASK", "ROOT_LINEAGE"}) {
        exec(
            owner,
            "insert into fuzegate.budget_policies (tenant_id, dimension, unit, currency, period,"
                + " limit_amount) values ('tenant-acme', ?, 'RECIPIENTS', '-', 'CUMULATIVE', 10)"
                + " on conflict do nothing",
            dimension);
        exec(
            owner,
            "insert into fuzegate.budget_accounts (account_id, tenant_id, dimension, dim_key,"
                + " unit, currency, period, limit_amount) values (?, 'tenant-acme', ?, ?,"
                + " 'RECIPIENTS', '-', 'ALL', 10)",
            "tenant-acme|" + dimension + "|" + taskId + "|RECIPIENTS|-|ALL",
            dimension,
            taskId);
      }
      owner.setAutoCommit(false);
      exec(
          owner,
          "insert into fuzegate.reservations (reservation_id, action_id, tenant_id, task_id,"
              + " contract_version, contract_digest, root_task_id, state, expires_at,"
              + " canonical_body, run_id, principal_id, workload_id, lifecycle_generation,"
              + " max_attempts, task_deadline) values (?, ?, 'tenant-acme', ?, 1, ?, ?, 'HELD',"
              + " now() + interval '1 hour', '\\x7b7d'::bytea, 'run-1', 'user-1', 'wl-a', 1, 6,"
              + " now() + interval '1 hour')",
          reservation,
          actionId,
          taskId,
          contractDigest,
          taskId);
      exec(
          owner,
          "insert into fuzegate.side_effect_ledger (action_id, reservation_id, tenant_id,"
              + " root_task_id, task_id, contract_version, run_id, principal_id, workload_id,"
              + " operation, effect_class, capabilities, destination_id, recipient_digest,"
              + " records, irreversible, status) values (?, ?, 'tenant-acme', ?, ?, 1, 'run-1',"
              + " 'user-1', 'wl-a', 'refund.create', 'MONEY_MOVEMENT', ARRAY['SPEND_MONEY'],"
              + " 'dest-synthetic-payments', ?, 1, true, 'RESERVED')",
          actionId,
          reservation,
          taskId,
          taskId,
          DIGEST);
      // LUW-P2 (R1): a refund reservation commits only with its two target claims (V26).
      exec(
          owner,
          "select fuzegate.claim_refund_targets(?, ?, 'tenant-acme', 'dest-synthetic-payments',"
              + " ?, ?)",
          reservation,
          actionId,
          "order-it-" + UUID.randomUUID().toString().substring(0, 12),
          "pay-it-" + UUID.randomUUID().toString().substring(0, 12));
      for (String dimension : new String[] {"TASK", "ROOT_LINEAGE"}) {
        exec(
            owner,
            "insert into fuzegate.reservation_lines (reservation_id, account_id, dimension, unit,"
                + " semantics, amount, effective_limit) values (?, ?, ?, 'RECIPIENTS',"
                + " 'CONSUMABLE', 1, 10)",
            reservation,
            "tenant-acme|" + dimension + "|" + taskId + "|RECIPIENTS|-|ALL",
            dimension);
      }
      owner.commit();
      owner.setAutoCommit(true);
      String intent =
          "insert into fuzegate.execution_intents (intent_id, action_id, attempt_number,"
              + " tenant_id, task_id, contract_version, contract_digest, lifecycle_generation,"
              + " envelope_digest, reservation_id, provider_idempotency_key, committed_at,"
              + " canonical_body) values (?, ?, ?, 'tenant-acme', ?, 1, ?, 1, ?, ?, ?, now(),"
              + " '\\x7b7d'::bytea)";
      // A fresh key for a retry is refused; the stored key is accepted for every attempt.
      rejected(
          CHECK_VIOLATION,
          owner,
          intent,
          "int-" + UUID.randomUUID(),
          actionId,
          1,
          taskId,
          contractDigest,
          DIGEST,
          reservation,
          key());
      exec(
          owner,
          intent,
          "int-" + UUID.randomUUID(),
          actionId,
          1,
          taskId,
          contractDigest,
          DIGEST,
          reservation,
          downstream);
      rejected(
          CHECK_VIOLATION,
          owner,
          intent,
          "int-" + UUID.randomUUID(),
          actionId,
          2,
          taskId,
          contractDigest,
          DIGEST,
          reservation,
          key());
      exec(
          owner,
          intent,
          "int-" + UUID.randomUUID(),
          actionId,
          2,
          taskId,
          contractDigest,
          DIGEST,
          reservation,
          downstream);
    }
  }

  private static String callerKeyOf(Connection c, String actionId) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement("select idempotency_key from fuzegate.actions where action_id = ?")) {
      s.setString(1, actionId);
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        return rows.getString(1);
      }
    }
  }

  private static boolean present(Connection c, String actionId) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement("select 1 from fuzegate.idempotency_records where action_id = ?")) {
      s.setString(1, actionId);
      try (ResultSet rows = s.executeQuery()) {
        return rows.next();
      }
    }
  }

  /** A record that expired a day ago, for an action in the given state. */
  private static String backdated(Connection owner, String state) throws SQLException {
    String callerKey = "idem-" + UUID.randomUUID();
    String actionId = action(owner, callerKey);
    owner.setAutoCommit(false);
    try {
      exec(owner, "alter table fuzegate.idempotency_records disable trigger user");
      exec(
          owner,
          "insert into fuzegate.idempotency_records (tenant_id, principal_id, workload_id,"
              + " operation, idempotency_key, request_digest, action_id, downstream_key,"
              + " created_at, resend_deadline, expires_at) values ('tenant-acme', 'user-1',"
              + " 'wl-a', 'refund.create', ?, ?, ?, ?, now() - interval '9 days',"
              + " now() - interval '3 days', now() - interval '1 day')",
          callerKey,
          DIGEST,
          actionId,
          key());
      exec(owner, "alter table fuzegate.idempotency_records enable trigger user");
      if (!"PROPOSED".equals(state)) {
        exec(
            owner,
            "update fuzegate.actions set state = ?, state_version = state_version + 1"
                + " where action_id = ?",
            state,
            actionId);
      }
      owner.commit();
    } finally {
      owner.setAutoCommit(true);
    }
    return actionId;
  }

  /** The sample contract under a fresh task id. */
  private static String task(Connection c) throws SQLException {
    String taskId = "task-it-" + UUID.randomUUID();
    TaskContract contract = SampleContracts.taskContract();
    exec(
        c,
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body) values (?, 1, ?, ?,"
            + " ?, 'SANDBOX', ?)",
        taskId,
        contract.tenant().value(),
        contract.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        CanonicalJson.bytes(contract.toJson()));
    exec(
        c,
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        taskId,
        contract.tenant().value(),
        taskId);
    return taskId;
  }
}
