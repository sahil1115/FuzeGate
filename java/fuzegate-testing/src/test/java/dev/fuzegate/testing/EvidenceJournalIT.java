package dev.fuzegate.testing;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.evidence.EvidenceChain;
import dev.fuzegate.domain.evidence.EvidenceRecord;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The V11 evidence journal on real PostgreSQL (Phase 9): append-only for every role, one hash chain
 * per stream under concurrent appends, canonical bodies that bind the task, trusted task lifecycle
 * records with actor and reason, and sensitive objective text kept out of the chain.
 *
 * <p>The assurance is labelled honestly: database append-only permissions and triggers, not
 * independent WORM. The owning role can still alter or drop the tables; an external witness and
 * export are Phase 14.
 */
@Tag("AT-EVID-01")
@Tag("AT-ROOT-01")
class EvidenceJournalIT {

  private static final String INSUFFICIENT_PRIVILEGE = "42501";
  private static final String CHECK_VIOLATION = "23514";
  private static final String TENANT = SampleContracts.TENANT.value();

  private final PostgresFixture db = PostgresFixture.shared();
  private final String database = db.migratedDatabase("fuzegate_p9_evidence");

  private Connection connect(DbRole role) throws SQLException {
    return db.connect(role, database);
  }

  private static void exec(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      s.execute();
    }
  }

  private void owner(String sql, Object... args) throws SQLException {
    try (Connection c = connect(DbRole.MIGRATOR)) {
      exec(c, sql, args);
    }
  }

  private List<Map<String, Object>> query(String sql, Object... args) throws SQLException {
    try (Connection c = connect(DbRole.MIGRATOR);
        PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      try (ResultSet rows = s.executeQuery()) {
        List<Map<String, Object>> out = new ArrayList<>();
        int n = rows.getMetaData().getColumnCount();
        while (rows.next()) {
          Map<String, Object> row = new LinkedHashMap<>();
          for (int i = 1; i <= n; i++) {
            row.put(rows.getMetaData().getColumnLabel(i), rows.getObject(i));
          }
          out.add(row);
        }
        return out;
      }
    }
  }

  private static String sqlState(ThrowingRunnable r) {
    try {
      r.run();
      return "OK";
    } catch (SQLException e) {
      return e.getSQLState();
    }
  }

  @FunctionalInterface
  private interface ThrowingRunnable {
    void run() throws SQLException;
  }

  /** A DRAFT task of the sample contract (version 1) under a fresh id, with its creation event. */
  private String task(Connection c) throws SQLException {
    // One transaction, as the control plane creates a task: the version, the task and its creation
    // event commit together, so the creation record names the event's actor and reason.
    boolean autoCommit = c.getAutoCommit();
    c.setAutoCommit(false);
    String taskId = "task-p9-" + UUID.randomUUID();
    TaskContract contract = SampleContracts.taskContract();
    exec(
        c,
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, 1, ?, ?, ?, 'SANDBOX', ?)",
        taskId,
        TENANT,
        contract.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        CanonicalJson.bytes(contract.toJson()));
    exec(
        c,
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        taskId,
        TENANT,
        taskId);
    event(c, taskId, 1, null, "DRAFT", 1, "AUTHORIZED_HUMAN", "user-author-01", "TASK_DRAFTED");
    c.commit();
    c.setAutoCommit(autoCommit);
    return taskId;
  }

  private static void event(
      Connection c,
      String taskId,
      int version,
      String from,
      String to,
      long toGeneration,
      String actor,
      String actorId,
      String reason)
      throws SQLException {
    exec(
        c,
        "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
            + " contract_version, from_state, to_state, from_generation, to_generation,"
            + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
            + " values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, now(), '\\x7b7d'::bytea)",
        "evt-" + UUID.randomUUID(),
        TENANT,
        taskId,
        version,
        from,
        to,
        toGeneration - 1,
        toGeneration,
        actor,
        actorId,
        reason);
  }

  private static void move(
      Connection c,
      String taskId,
      String from,
      String to,
      long toGeneration,
      String actor,
      String actorId,
      String reason)
      throws SQLException {
    event(c, taskId, 1, from, to, toGeneration, actor, actorId, reason);
    exec(
        c,
        "update fuzegate.tasks set lifecycle_state = ?, lifecycle_generation = ? where task_id = ?",
        to,
        toGeneration,
        taskId);
  }

  private List<EvidenceRecord> stream(String kind, String streamId) throws SQLException {
    List<EvidenceRecord> records = new ArrayList<>();
    for (Map<String, Object> row :
        query(
            "select tenant_id, stream_kind, stream_id, seq, prev_hash, record_hash, record_type,"
                + " convert_from(body, 'UTF8') as body from fuzegate.evidence_records"
                + " where tenant_id = ? and stream_kind = ? and stream_id = ? order by seq",
            TENANT,
            kind,
            streamId)) {
      records.add(
          new EvidenceRecord(
              (String) row.get("tenant_id"),
              (String) row.get("stream_kind"),
              (String) row.get("stream_id"),
              ((Number) row.get("seq")).longValue(),
              (String) row.get("prev_hash"),
              (String) row.get("record_hash"),
              (String) row.get("record_type"),
              (String) row.get("body")));
    }
    return records;
  }

  private EvidenceChain.Head head(String kind, String streamId) throws SQLException {
    Map<String, Object> row =
        query(
                "select head_seq, head_hash from fuzegate.evidence_streams"
                    + " where tenant_id = ? and stream_kind = ? and stream_id = ?",
                TENANT,
                kind,
                streamId)
            .get(0);
    return new EvidenceChain.Head(
        ((Number) row.get("head_seq")).longValue(), (String) row.get("head_hash"));
  }

  private static Map<String, String> fields(EvidenceRecord r) {
    Map<String, String> out = new LinkedHashMap<>();
    dev.fuzegate.contracts.json.StrictJsonParser.parseObject(
            r.body().getBytes(StandardCharsets.UTF_8),
            dev.fuzegate.contracts.json.ParseLimits.TRUSTED_RECORD)
        .members()
        .forEach(
            (k, v) ->
                out.put(
                    k,
                    v instanceof dev.fuzegate.contracts.json.JsonString s
                        ? s.value()
                        : CanonicalJson.string(v)));
    return out;
  }

  // ------------------------------------------------------------------------ write permissions

  @Test
  void noApplicationRoleCanWriteDeleteTruncateOrRetargetEvidence() throws SQLException {
    for (DbRole role :
        new DbRole[] {DbRole.BROKER, DbRole.EXECUTOR, DbRole.CONTROL, DbRole.SUPERVISOR}) {
      try (Connection c = connect(role);
          Statement s = c.createStatement()) {
        for (String table :
            new String[] {
              "evidence_records", "evidence_streams", "evidence_payloads", "evidence_settings"
            }) {
          for (String write :
              new String[] {
                "insert into fuzegate."
                    + table
                    + " select * from fuzegate."
                    + table
                    + " where false",
                "update fuzegate." + table + " set tenant_id = tenant_id",
                "delete from fuzegate." + table,
                "truncate fuzegate." + table,
                "alter table fuzegate." + table + " disable trigger user"
              }) {
            if (table.equals("evidence_settings") && write.contains("tenant_id")) {
              write = "update fuzegate.evidence_settings set retention_days = 1";
            }
            String statement = write;
            assertThat(sqlState(() -> s.execute(statement)))
                .as(role + ": " + statement)
                .isIn(INSUFFICIENT_PRIVILEGE, "42501");
          }
        }
        for (String call :
            new String[] {
              "select fuzegate.append_evidence('tenant-acme', 'TENANT', 'tenant-acme', 'FORGED',"
                  + " '{}'::jsonb)",
              "select fuzegate.evidence_canonical('{}'::jsonb)",
              "set session_replication_role = replica"
            }) {
          assertThat(sqlState(() -> s.execute(call)))
              .as(role + ": " + call)
              .isEqualTo(INSUFFICIENT_PRIVILEGE);
        }
      }
    }
    // Retention and the assurance label are fixed: not even the owning role changes them in place.
    assertThat(sqlState(() -> owner("update fuzegate.evidence_settings set retention_days = 365")))
        .isEqualTo(INSUFFICIENT_PRIVILEGE);
    assertThat(query("select assurance, signing_key_id from fuzegate.evidence_settings").get(0))
        .containsEntry("assurance", "DATABASE_APPEND_ONLY_NOT_INDEPENDENT_WORM")
        .containsEntry("signing_key_id", null);
  }

  @Test
  @Tag("ADV-15")
  void theOwnerCannotEditDeleteTruncateOrForgeRecordsThroughTheTables() throws SQLException {
    String taskId;
    try (Connection c = connect(DbRole.MIGRATOR)) {
      taskId = task(c);
    }
    List<EvidenceRecord> before = stream("TASK", taskId);
    assertThat(before).isNotEmpty();
    EvidenceRecord first = before.get(0);
    for (String sql :
        new String[] {
          "update fuzegate.evidence_records set record_type = 'FORGED' where record_hash = ?",
          "delete from fuzegate.evidence_records where record_hash = ?"
        }) {
      assertThat(sqlState(() -> owner(sql, first.recordHash()))).isEqualTo(INSUFFICIENT_PRIVILEGE);
    }
    assertThat(sqlState(() -> owner("truncate fuzegate.evidence_records cascade")))
        .isEqualTo(INSUFFICIENT_PRIVILEGE);
    assertThat(
            sqlState(
                () ->
                    owner(
                        "update fuzegate.evidence_streams set head_seq = 0,"
                            + " head_hash = 'sha256:' || repeat('0', 64) where stream_id = ?",
                        taskId)))
        .isEqualTo(CHECK_VIOLATION);
    // A forged insert must be canonical, describe itself and sit exactly at the head: a copy of an
    // existing position is a duplicate key, and the next position with a wrong previous hash is
    // refused by the chain trigger.
    EvidenceChain.Head head = head("TASK", taskId);
    assertThat(forge(taskId, 1)).isEqualTo("23505");
    assertThat(forge(taskId, head.seq() + 1)).isEqualTo(CHECK_VIOLATION);
    assertThat(stream("TASK", taskId)).isEqualTo(before);
    assertThat(EvidenceChain.verify(stream("TASK", taskId), Optional.of(head)))
        .isInstanceOf(EvidenceChain.Valid.class);
  }

  /** The owner inserts a canonical, self-describing record whose previous hash is all zeros. */
  private String forge(String taskId, long seq) {
    String forged =
        "{\"hash_domain\":\"fuzegate:evidence-record:v1\",\"prev_hash\":\"sha256:"
            + "0".repeat(64)
            + "\",\"record_type\":\"FORGED\",\"schema_version\":\"fuzegate.evidence-record.v1\","
            + "\"seq\":"
            + seq
            + ",\"stream_id\":\""
            + taskId
            + "\",\"stream_kind\":\"TASK\",\"tenant_id\":\""
            + TENANT
            + "\"}";
    byte[] body = forged.getBytes(StandardCharsets.UTF_8);
    return sqlState(
        () ->
            owner(
                "insert into fuzegate.evidence_records (tenant_id, stream_kind, stream_id, seq,"
                    + " prev_hash, record_hash, record_type, schema_version, hash_domain,"
                    + " recorded_at, body) values (?, 'TASK', ?, ?, 'sha256:' || repeat('0', 64),"
                    + " fuzegate.record_digest('fuzegate:evidence-record:v1', ?), 'FORGED',"
                    + " 'fuzegate.evidence-record.v1', 'fuzegate:evidence-record:v1', now(), ?)",
                TENANT,
                taskId,
                seq,
                body,
                body));
  }

  // ------------------------------------------------------------------------ chain integrity

  @Test
  @Tag("AT-EVID-02")
  void concurrentAppendsKeepOneContiguousVerifiableChainPerStream() throws Exception {
    String taskA;
    String taskB;
    String actionA = "act-p9-" + UUID.randomUUID();
    String actionB = "act-p9-" + UUID.randomUUID();
    try (Connection c = connect(DbRole.MIGRATOR)) {
      taskA = task(c);
      taskB = task(c);
      for (String[] pair : new String[][] {{actionA, taskA}, {actionB, taskB}}) {
        exec(
            c,
            "insert into fuzegate.actions (action_id, tenant_id, operation, request_id,"
                + " idempotency_key, request_digest, state) values (?, ?, 'refund.create', ?, ?,"
                + " ?, 'PROPOSED')",
            pair[0],
            TENANT,
            "req-" + pair[0],
            "idem-" + pair[0],
            SampleContracts.ZERO_DIGEST.value());
      }
    }
    String contractDigest = SampleContracts.taskContract().contractDigest().value();
    int threads = 16;
    int perThread = 20;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    CountDownLatch go = new CountDownLatch(1);
    List<Future<Integer>> done = new ArrayList<>();
    try {
      for (int t = 0; t < threads; t++) {
        int worker = t;
        done.add(
            pool.submit(
                () -> {
                  go.await();
                  int appended = 0;
                  try (Connection c = connect(DbRole.MIGRATOR)) {
                    // Half the workers append two records per transaction.
                    boolean batched = worker % 2 == 0;
                    c.setAutoCommit(!batched);
                    for (int i = 0; i < perThread; i++) {
                      boolean a = (worker + i) % 3 != 0;
                      exec(
                          c,
                          "insert into fuzegate.decisions (decision_id, action_id, tenant_id,"
                              + " action_digest, task_id, contract_version, contract_digest,"
                              + " lifecycle_generation, outcome, evaluated_at, canonical_body)"
                              + " values (?, ?, ?, ?, ?, 1, ?, 1, 'DENY', now(),"
                              + " '\\x7b7d'::bytea)",
                          "dec-" + UUID.randomUUID(),
                          a ? actionA : actionB,
                          TENANT,
                          SampleContracts.ZERO_DIGEST.value(),
                          a ? taskA : taskB,
                          contractDigest);
                      appended++;
                      if (batched && i % 2 == 1) {
                        c.commit();
                      }
                    }
                    if (batched) {
                      c.commit();
                    }
                  }
                  return appended;
                }));
      }
      go.countDown();
      int total = 0;
      for (Future<Integer> f : done) {
        total += f.get();
      }
      assertThat(total).isEqualTo(threads * perThread);
    } finally {
      pool.shutdownNow();
    }
    long decisions = 0;
    for (String task : List.of(taskA, taskB)) {
      List<EvidenceRecord> records = stream("TASK", task);
      EvidenceChain.Verification verification =
          EvidenceChain.verify(records, Optional.of(head("TASK", task)));
      assertThat(verification).as(task).isInstanceOf(EvidenceChain.Valid.class);
      for (int i = 0; i < records.size(); i++) {
        assertThat(records.get(i).seq()).isEqualTo(i + 1L);
      }
      decisions += records.stream().filter(r -> r.recordType().equals("DECISION")).count();
      // Every decision record binds the task version, digest and the action.
      records.stream()
          .filter(r -> r.recordType().equals("DECISION"))
          .map(EvidenceJournalIT::fields)
          .forEach(
              f ->
                  assertThat(f)
                      .containsEntry("task_id", task)
                      .containsEntry("contract_version", "1")
                      .containsEntry("contract_digest", contractDigest)
                      .containsEntry("lifecycle_generation", "1")
                      .containsKey("action_id"));
    }
    assertThat(decisions).isEqualTo((long) threads * perThread);
    assertThat(
            query(
                    "select count(*) as n from fuzegate.evidence_records"
                        + " group by tenant_id, stream_kind, stream_id, seq having count(*) > 1")
                .size())
        .isZero();
  }

  @Test
  @Tag("ADV-15")
  void aCopiedChainThatIsCorruptedIsDetected() throws SQLException {
    String taskId;
    try (Connection c = connect(DbRole.MIGRATOR)) {
      taskId = task(c);
      move(c, taskId, "DRAFT", "ACTIVE", 2, "AUTHORIZED_HUMAN", "user-alice", "ACTIVATED");
      move(c, taskId, "ACTIVE", "PAUSED", 3, "SUPERVISOR", null, "OPERATOR_PAUSE");
    }
    List<EvidenceRecord> copy = new ArrayList<>(stream("TASK", taskId));
    assertThat(EvidenceChain.verify(copy)).isInstanceOf(EvidenceChain.Valid.class);
    EvidenceRecord last = copy.get(copy.size() - 1);
    copy.set(
        copy.size() - 1,
        new EvidenceRecord(
            last.tenant(),
            last.streamKind(),
            last.streamId(),
            last.seq(),
            last.prevHash(),
            last.recordHash(),
            last.recordType(),
            last.body().replace("OPERATOR_PAUSE", "OPERATOR_OKAY")));
    assertThat(EvidenceChain.verify(copy))
        .isEqualTo(
            new EvidenceChain.Broken(
                last.seq(), EvidenceChain.Failure.HASH_MISMATCH, copy.size() - 1));
    List<EvidenceRecord> truncated = new ArrayList<>(stream("TASK", taskId));
    truncated.remove(truncated.size() - 1);
    assertThat(EvidenceChain.verify(truncated, Optional.of(head("TASK", taskId))))
        .extracting(v -> ((EvidenceChain.Broken) v).failure())
        .isEqualTo(EvidenceChain.Failure.TRUNCATED);
  }

  @Test
  void databaseCanonicalBytesAreTheJavaRfc8785Bytes() throws SQLException {
    JsonObject tricky =
        JsonObject.builder()
            .put("z_last", "plain")
            .put("a_first", "quote \" backslash \\ slash / tab \t newline \n bell \u0007 end")
            .put("m_unicode", "café ✓   𝄞")
            .put("n_int", 9_007_199_254_740L)
            .put("n_neg", -42)
            .put("b_bool", true)
            .build();
    String json = CanonicalJson.string(tricky);
    List<Map<String, Object>> rows =
        query("select fuzegate.evidence_canonical(?::jsonb) as bytes", json);
    assertThat(new String((byte[]) rows.get(0).get("bytes"), StandardCharsets.UTF_8))
        .isEqualTo(json);
    assertThat(sqlState(() -> query("select fuzegate.evidence_canonical('{\"a\":{\"b\":1}}')")))
        .isEqualTo(CHECK_VIOLATION);
    assertThat(sqlState(() -> query("select fuzegate.evidence_canonical('{\"a\":1.5}')")))
        .isEqualTo(CHECK_VIOLATION);
    assertThat(DigestDomain.EVIDENCE_RECORD.tag()).isEqualTo("fuzegate:evidence-record:v1");
  }

  // ------------------------------------------------------------------------ task lifecycle

  @Test
  @Tag("TINV-06")
  @Tag("TINV-11")
  @Tag("AT-TASK-11")
  void trustedTaskChangesAreRecordedWithActorReasonAndBinding() throws SQLException {
    String taskId;
    String changeId = "chg-" + UUID.randomUUID();
    TaskContract v1 = SampleContracts.taskContract();
    String v2Digest = "sha256:" + "2b".repeat(32);
    try (Connection c = connect(DbRole.MIGRATOR)) {
      taskId = task(c);
      move(
          c, taskId, "DRAFT", "ACTIVE", 2, "AUTHORIZED_HUMAN", "user-alice", "ACTIVATION_REVIEWED");
      exec(
          c,
          "insert into fuzegate.workloads (workload_id, tenant_id, status)"
              + " values ('wl-support-agent', ?, 'ACTIVE') on conflict do nothing",
          TENANT);
      exec(
          c,
          "insert into fuzegate.runs (run_id, tenant_id, workload_id, initiating_principal,"
              + " environment, status, started_at, expires_at) values (?, ?, 'wl-support-agent',"
              + " 'user-support-lead-01', 'SANDBOX', 'ACTIVE', now(), now() + interval '1 day')",
          "run-" + taskId,
          TENANT);
    }
    owner(
        "insert into fuzegate.task_bindings (binding_id, tenant_id, task_id, workload_id, run_id,"
            + " initiating_principal, environment, bound_by_type, bound_by_id, bound_at,"
            + " canonical_body) values (?, ?, ?, 'wl-support-agent', ?, 'user-support-lead-01',"
            + " 'SANDBOX', 'TRUSTED_WORKFLOW', 'wf-support', now(), '\\x7b7d'::bytea)",
        "bind-" + taskId,
        TENANT,
        taskId,
        "run-" + taskId);
    try (Connection c = connect(DbRole.MIGRATOR)) {
      c.setAutoCommit(false);
      exec(
          c,
          "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
              + " contract_digest, schema_version, environment, canonical_body)"
              + " values (?, 2, ?, ?, ?, 'SANDBOX', ?)",
          taskId,
          TENANT,
          v2Digest,
          TaskContract.SCHEMA_VERSION,
          CanonicalJson.bytes(v1.toJson()));
      exec(
          c,
          "insert into fuzegate.task_change_requests (change_id, tenant_id, task_id,"
              + " base_contract_version, base_contract_digest, base_lifecycle_generation,"
              + " proposed_contract_digest, requested_by_type, status, created_at, canonical_body,"
              + " change_class, approved_at, effective_at, published_at)"
              + " values (?, ?, ?, 1, ?, 2, ?, 'AUTHORIZED_HUMAN', 'APPROVED', now(),"
              + " '\\x7b7d'::bytea, 'NARROWING', now(), now(), now())",
          changeId,
          TENANT,
          taskId,
          v1.contractDigest().value(),
          v2Digest);
      exec(
          c,
          "update fuzegate.tasks set current_contract_version = 2, lifecycle_generation = 3"
              + " where task_id = ?",
          taskId);
      exec(
          c,
          "insert into fuzegate.task_version_publications (task_id, tenant_id, contract_version,"
              + " contract_digest, change_id, change_class, from_generation, to_generation,"
              + " published_by_type, published_by_id, invalidated_approvals, revoked_grants,"
              + " claimed_attempts, unknown_reservations) values (?, ?, 2, ?, ?, 'NARROWING', 2,"
              + " 3, 'AUTHORIZED_HUMAN', 'user-bob', 0, 0, 0, 0)",
          taskId,
          TENANT,
          v2Digest,
          changeId);
      c.commit();
      c.setAutoCommit(true);
      event(c, taskId, 2, "ACTIVE", "PAUSED", 4, "SUPERVISOR", null, "ANOMALY_HOLD");
      exec(
          c,
          "update fuzegate.tasks set lifecycle_state = 'PAUSED', lifecycle_generation = 4"
              + " where task_id = ?",
          taskId);
      event(c, taskId, 2, "PAUSED", "ACTIVE", 5, "AUTHORIZED_HUMAN", "user-alice", "RESUME_OK");
      exec(
          c,
          "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 5"
              + " where task_id = ?",
          taskId);
      exec(c, "update fuzegate.task_bindings set revoked_at = now() where task_id = ?", taskId);
      event(c, taskId, 2, "ACTIVE", "REVOKED", 6, "AUTHORIZED_HUMAN", "user-alice", "SCOPE_DONE");
      exec(
          c,
          "update fuzegate.tasks set lifecycle_state = 'REVOKED', lifecycle_generation = 6"
              + " where task_id = ?",
          taskId);
    }
    List<EvidenceRecord> records = stream("TASK", taskId);
    assertThat(records)
        .extracting(EvidenceRecord::recordType)
        .containsExactly(
            "TASK_VERSION_RECORDED",
            "TASK_CREATED",
            "TASK_ACTIVATED",
            "TASK_ASSIGNED",
            "TASK_VERSION_RECORDED",
            "TASK_VERSION_CHANGED",
            "TASK_PAUSED",
            "TASK_RESUMED",
            "TASK_ASSIGNMENT_REVOKED",
            "TASK_REVOKED");
    List<Map<String, String>> f = records.stream().map(EvidenceJournalIT::fields).toList();
    assertThat(f.get(1))
        .containsEntry("actor_type", "AUTHORIZED_HUMAN")
        .containsEntry("actor_id", "user-author-01")
        .containsEntry("reason_code", "TASK_DRAFTED")
        .containsEntry("lifecycle_generation", "1");
    assertThat(f.get(2))
        .containsEntry("actor_id", "user-alice")
        .containsEntry("reason_code", "ACTIVATION_REVIEWED")
        .containsEntry("from_state", "DRAFT")
        .containsEntry("contract_digest", v1.contractDigest().value());
    assertThat(f.get(3))
        .containsEntry("actor_type", "TRUSTED_WORKFLOW")
        .containsEntry("actor_id", "wf-support")
        .containsEntry("run_id", "run-" + taskId);
    assertThat(f.get(5))
        .containsEntry("actor_type", "AUTHORIZED_HUMAN")
        .containsEntry("actor_id", "user-bob")
        .containsEntry("reason_code", "CHANGE_NARROWING")
        .containsEntry("change_id", changeId)
        .containsEntry("contract_version", "2")
        .containsEntry("from_contract_version", "1")
        .containsEntry("contract_digest", v2Digest)
        .containsEntry("lifecycle_generation", "3");
    assertThat(f.get(6))
        .containsEntry("actor_type", "SUPERVISOR")
        .containsEntry("reason_code", "ANOMALY_HOLD")
        .doesNotContainKey("actor_id");
    assertThat(f.get(7)).containsEntry("reason_code", "RESUME_OK");
    assertThat(f.get(9))
        .containsEntry("reason_code", "SCOPE_DONE")
        .containsEntry("lifecycle_generation", "6");
    assertThat(EvidenceChain.verify(records, Optional.of(head("TASK", taskId))))
        .isInstanceOf(EvidenceChain.Valid.class);
  }

  @Test
  @Tag("TINV-06")
  void anUnrecordedOwnerChangeIsLabelledNotRecordedNeverAttributed() throws SQLException {
    String taskId;
    try (Connection c = connect(DbRole.MIGRATOR)) {
      taskId = task(c);
      exec(
          c,
          "update fuzegate.tasks set lifecycle_state = 'REVOKED', lifecycle_generation = 2"
              + " where task_id = ?",
          taskId);
    }
    assertThat(fields(stream("TASK", taskId).getLast()))
        .containsEntry("record_type", "TASK_REVOKED")
        .containsEntry("actor_type", "NOT_RECORDED")
        .containsEntry("reason_code", "NOT_RECORDED")
        .containsEntry("service", "OPERATOR")
        .doesNotContainKey("actor_id");
  }

  @Test
  @Tag("TINV-06")
  void theControlPlaneCannotChangeATaskWithoutRecordingActorAndReason() throws SQLException {
    String taskId;
    try (Connection c = connect(DbRole.MIGRATOR)) {
      taskId = task(c);
      move(c, taskId, "DRAFT", "ACTIVE", 2, "AUTHORIZED_HUMAN", "user-alice", "ACTIVATED");
    }
    try (Connection control = connect(DbRole.CONTROL)) {
      assertThat(
              sqlState(
                  () ->
                      exec(
                          control,
                          "update fuzegate.tasks set lifecycle_state = 'PAUSED',"
                              + " lifecycle_generation = 3 where task_id = ?",
                          taskId)))
          .isEqualTo(CHECK_VIOLATION);
      control.setAutoCommit(false);
      move(control, taskId, "ACTIVE", "PAUSED", 3, "AUTHORIZED_HUMAN", "user-alice", "HOLD");
      control.commit();
    }
    assertThat(stream("TASK", taskId))
        .extracting(EvidenceRecord::recordType)
        .endsWith("TASK_PAUSED")
        .containsOnlyOnce("TASK_PAUSED");
    assertThat(fields(stream("TASK", taskId).getLast()))
        .containsEntry("service", "CONTROL_PLANE")
        .containsEntry("db_role", "fuzegate_control")
        .containsEntry("reason_code", "HOLD");
  }

  // ------------------------------------------------------------------------ payload separation

  @Test
  @Tag("INV-13")
  void theObjectiveIsKeptOutOfTheChainAsASaltedSeparatePayload() throws SQLException {
    String taskId;
    try (Connection c = connect(DbRole.MIGRATOR)) {
      taskId = task(c);
    }
    String objective = SampleContracts.taskContract().objective();
    EvidenceRecord version = stream("TASK", taskId).get(0);
    assertThat(version.recordType()).isEqualTo("TASK_VERSION_RECORDED");
    assertThat(version.body()).doesNotContain(objective);
    String payloadDigest = fields(version).get("payload_digest");
    assertThat(payloadDigest).startsWith("sha256:");
    Map<String, Object> payload =
        query(
                "select payload_class, convert_from(content, 'UTF8') as content,"
                    + " fuzegate.record_digest('fuzegate:evidence-payload:v1', content) as digest"
                    + " from fuzegate.evidence_payloads where payload_digest = ?",
                payloadDigest)
            .get(0);
    assertThat(payload)
        .containsEntry("payload_class", "TASK_OBJECTIVE")
        .containsEntry("digest", payloadDigest);
    assertThat((String) payload.get("content")).contains("\"salt\":\"").contains("\"text\":\"");
    // Two versions with the same objective do not share a digest (the salt).
    String other;
    try (Connection c = connect(DbRole.MIGRATOR)) {
      other = task(c);
    }
    assertThat(fields(stream("TASK", other).get(0)).get("payload_digest"))
        .isNotEqualTo(payloadDigest);
    for (EvidenceRecord r : stream("TASK", taskId)) {
      assertThat(r.body()).doesNotContain(objective).doesNotContain("\"objective\"");
    }
  }
}
