package dev.fuzegate.evidence;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.EvidenceVerifier;
import dev.fuzegate.verifier.EvidenceVerifier.Verdict;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Phase 14 on real PostgreSQL (V16): only the exporter records checkpoints and only as the exact
 * continuation of the stored records; no ordinary writer can erase evidence or shorten retention; a
 * real journal exports, is witnessed and verifies, with lag reported; erasure needs a request and a
 * different, authorized, MFA-verified reviewer, removes the database copy, destroys the export key,
 * is itself recorded immutably, and leaves the chain verifiable.
 */
@Tag("AT-EVID-01")
@Tag("AT-EVID-05")
@Tag("GNG-11")
class EvidenceExportIT {

  private static final String INSUFFICIENT_PRIVILEGE = "42501";
  private static final String TENANT = SampleContracts.TENANT.value();
  private static final TaskContract CONTRACT = SampleContracts.taskContract();
  private static final String TASK = CONTRACT.taskId().value();
  private static final String ISSUER = "https://idp.fuzegate.test";

  @TempDir Path tmp;

  private final PostgresFixture pg = PostgresFixture.shared();
  private String database;

  private String database(String name) {
    database = pg.migratedDatabase("fuzegate_p14_" + name);
    return database;
  }

  private Connection connect(DbRole role) throws SQLException {
    return pg.connect(role, database);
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

  private List<Map<String, Object>> query(DbRole role, String sql, Object... args)
      throws SQLException {
    try (Connection c = connect(role);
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

  private String sqlState(DbRole role, String sql) {
    try (Connection c = connect(role)) {
      c.setAutoCommit(false);
      try (Statement s = c.createStatement()) {
        s.execute(sql);
        c.rollback();
        return "OK";
      }
    } catch (SQLException e) {
      return e.getSQLState();
    }
  }

  // --------------------------------------------------------------------------------- fixtures

  /** The sample task, created as the control plane would (version, task and event together). */
  private void createTask() throws SQLException {
    try (Connection c = connect(DbRole.MIGRATOR)) {
      c.setAutoCommit(false);
      exec(
          c,
          "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
              + " contract_digest, schema_version, environment, canonical_body)"
              + " values (?, 1, ?, ?, ?, 'SANDBOX', ?)",
          TASK,
          TENANT,
          CONTRACT.contractDigest().value(),
          TaskContract.SCHEMA_VERSION,
          CanonicalJson.bytes(CONTRACT.toJson()));
      exec(
          c,
          "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
              + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
          TASK,
          TENANT,
          TASK);
      event(c, null, "DRAFT", 1, "TASK_DRAFTED");
      c.commit();
    }
    move("DRAFT", "ACTIVE", 2, "TASK_ACTIVATED");
    move("ACTIVE", "PAUSED", 3, "OPERATOR_PAUSE");
  }

  private static void event(Connection c, String from, String to, long gen, String reason)
      throws SQLException {
    exec(
        c,
        "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
            + " contract_version, from_state, to_state, from_generation, to_generation,"
            + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
            + " values (?, ?, ?, 1, ?, ?, ?, ?, 'AUTHORIZED_HUMAN', 'user-author-01', ?, now(),"
            + " '\\x7b7d'::bytea)",
        "evt-" + UUID.randomUUID(),
        TENANT,
        TASK,
        from,
        to,
        gen - 1,
        gen,
        reason);
  }

  private void move(String from, String to, long gen, String reason) throws SQLException {
    try (Connection c = connect(DbRole.MIGRATOR)) {
      c.setAutoCommit(false);
      event(c, from, to, gen, reason);
      exec(
          c,
          "update fuzegate.tasks set lifecycle_state = ?, lifecycle_generation = ? where task_id = ?",
          to,
          gen,
          TASK);
      c.commit();
    }
  }

  /**
   * Privacy officers: s-1 requests (and also holds the reviewer role), s-2 reviews, s-3 has none.
   */
  private void humans() throws SQLException {
    for (String n : List.of("1", "2", "3")) {
      owner(
          "insert into fuzegate.principals (tenant_id, principal_id, status) values (?, ?, 'ACTIVE')",
          TENANT,
          "user-privacy-" + n);
      owner(
          "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
              + " values (?, ?, ?, ?, 'ACTIVE')",
          ISSUER,
          "s-" + n,
          TENANT,
          "user-privacy-" + n);
    }
    for (String[] grant :
        List.of(
            new String[] {"1", "EVIDENCE_ERASURE_REQUESTER"},
            new String[] {"1", "EVIDENCE_ERASURE_REVIEWER"},
            new String[] {"2", "EVIDENCE_ERASURE_REVIEWER"})) {
      owner(
          "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
              + " values (?, ?, ?, '-')",
          TENANT,
          "user-privacy-" + grant[0],
          grant[1]);
    }
  }

  private static ErasureWorkflow.Actor human(String n, boolean mfa) {
    return new ErasureWorkflow.Actor(ISSUER, "s-" + n, mfa);
  }

  private String objectivePayload() throws SQLException {
    return (String)
        query(
                DbRole.MIGRATOR,
                "select payload_digest from fuzegate.evidence_records where task_id = ?"
                    + " and record_type = 'TASK_VERSION_RECORDED'",
                TASK)
            .getFirst()
            .get("payload_digest");
  }

  /** The exporter, its destination, the key provider and the independent witness of one test. */
  private final class World {
    final Rig rig = new Rig(tmp);
    final LocalWriteOnceSink sink =
        new LocalWriteOnceSink(tmp.resolve("export"), Duration.ofDays(2555), rig.clock);

    EvidenceExporter exporter(boolean withWitness) {
      return new EvidenceExporter(
          () -> connect(DbRole.EVIDENCE),
          rig.k1,
          sink,
          rig.keys,
          withWitness ? Optional.of(rig.witness) : Optional.empty(),
          rig.clock,
          1_000);
    }

    /** The real objective's payload key, released to this verifier by the key custodian. */
    byte[] releasedKeys() throws SQLException {
      return CanonicalJson.bytes(
          rig.keys.release(TENANT, List.of(PayloadSealer.keyRef(TENANT, objectivePayload()))));
    }

    EvidenceVerifier.Result verify(Optional<byte[]> keys) {
      return EvidenceVerifier.verify(
          new EvidenceVerifier.Inputs(
              sink.root(),
              rig.trust,
              Optional.of(rig.witnessState()),
              keys,
              Optional.empty(),
              Rig.T0.plus(Duration.ofMinutes(5))));
    }
  }

  // ------------------------------------------------------------------------------------ tests

  @Test
  @Tag("AT-ROOT-01")
  void onlyTheExporterRecordsCheckpointsAndNoOrdinaryWriterCanEraseOrShortenRetention()
      throws SQLException {
    database("roles");
    createTask();
    List<String> refusedForAll =
        List.of(
            "insert into fuzegate.evidence_records default values",
            "update fuzegate.evidence_records set record_type = record_type",
            "delete from fuzegate.evidence_records",
            "update fuzegate.evidence_streams set head_seq = head_seq",
            "update fuzegate.evidence_settings set retention_days = 365",
            "update fuzegate.evidence_payloads set content = null",
            "delete from fuzegate.evidence_payloads",
            "insert into fuzegate.evidence_checkpoints default values",
            "delete from fuzegate.evidence_checkpoints",
            "update fuzegate.evidence_erasure_requests set state = 'REQUESTED'",
            "delete from fuzegate.evidence_erasure_requests",
            "alter table fuzegate.evidence_checkpoints disable trigger user",
            "select fuzegate.append_evidence('"
                + TENANT
                + "', 'TENANT', '"
                + TENANT
                + "', 'FORGED', '{}'::jsonb)",
            "set role fuzegate_migrator");
    String checkpoint = "select fuzegate.record_evidence_checkpoint('\\x7b7d'::bytea, 'x')";
    String erase = "select fuzegate.execute_evidence_erasure('req-1', '" + TENANT + "')";
    String request =
        "select fuzegate.request_evidence_erasure('req-1', '"
            + TENANT
            + "', 'sha256:"
            + "0".repeat(64)
            + "', 'SUBJECT_REQUEST', 'https://x', 's', true)";
    Map<DbRole, List<String>> refused = new LinkedHashMap<>();
    for (DbRole role :
        List.of(
            DbRole.BROKER,
            DbRole.EXECUTOR,
            DbRole.CONTROL,
            DbRole.SUPERVISOR,
            DbRole.EVIDENCE,
            DbRole.PRIVACY)) {
      List<String> statements = new ArrayList<>(refusedForAll);
      if (role != DbRole.EVIDENCE) {
        statements.add(checkpoint);
        statements.add("select count(*) from fuzegate.evidence_checkpoints");
      }
      if (role != DbRole.PRIVACY) {
        statements.add(erase);
        statements.add(request);
      }
      if (role != DbRole.EVIDENCE) {
        // Only the exporter reads the journal and payloads; the privacy workflow never does.
        statements.add("select count(*) from fuzegate.evidence_records");
        statements.add("select count(*) from fuzegate.evidence_payloads");
      }
      for (String sql : statements) {
        assertThat(sqlState(role, sql)).as(role + ": " + sql).isEqualTo(INSUFFICIENT_PRIVILEGE);
      }
      refused.put(role, statements);
    }
    // What each new role may do, and nothing more.
    assertThat(sqlState(DbRole.EVIDENCE, "select count(*) from fuzegate.evidence_records"))
        .isEqualTo("OK");
    assertThat(sqlState(DbRole.EVIDENCE, checkpoint)).isEqualTo("OK");
    assertThat(sqlState(DbRole.PRIVACY, erase)).isEqualTo("OK");
    // Retention is unchanged and still labelled honestly.
    assertThat(
            query(
                    DbRole.MIGRATOR,
                    "select retention_days, assurance from fuzegate.evidence_settings")
                .getFirst())
        .containsEntry("retention_days", 2555)
        .containsEntry("assurance", "DATABASE_APPEND_ONLY_NOT_INDEPENDENT_WORM");
    // The owner cannot change a payload outside an approved erasure, nor delete one.
    assertThat(sqlState(DbRole.MIGRATOR, "update fuzegate.evidence_payloads set content = null"))
        .isEqualTo(INSUFFICIENT_PRIVILEGE);
    assertThat(sqlState(DbRole.MIGRATOR, "delete from fuzegate.evidence_payloads"))
        .isEqualTo(INSUFFICIENT_PRIVILEGE);
    assertThat(refused).hasSize(6);
  }

  @Test
  @Tag("ADV-15")
  void theDatabaseRecordsOnlyTheExactContinuationOfStoredRecordsAndTheLastCheckpoint()
      throws Exception {
    database("continuity");
    createTask();
    List<StoredRecord> rows = new ArrayList<>();
    for (Map<String, Object> r :
        query(
            DbRole.EVIDENCE,
            "select seq, prev_hash, record_hash, record_type, convert_from(body, 'UTF8') as body"
                + " from fuzegate.evidence_records where stream_kind = 'TASK' and stream_id = ?"
                + " order by seq",
            TASK)) {
      rows.add(
          new StoredRecord(
              TENANT,
              "TASK",
              TASK,
              ((Number) r.get("seq")).longValue(),
              (String) r.get("prev_hash"),
              (String) r.get("record_hash"),
              (String) r.get("record_type"),
              (String) r.get("body")));
    }
    assertThat(rows).hasSizeGreaterThanOrEqualTo(4);
    Rig rig = new Rig(tmp);
    SegmentBuilder.Built first =
        SegmentBuilder.build(rows, 1, 2, Optional.empty(), rig.basis, List.of(), rig.k1, Rig.T0);
    assertThat(record(first)).isEqualTo("RECORDED");
    assertThat(record(first)).isEqualTo("ALREADY_RECORDED");
    // A different checkpoint #1 (a fork) and a checkpoint #2 that skips a record.
    SegmentBuilder.Built fork =
        SegmentBuilder.build(
            rows, 1, 2, Optional.empty(), rig.basis, List.of(), rig.k1, Rig.T0.plusSeconds(1));
    assertThat(record(fork)).isEqualTo("CHECKPOINT_CONFLICT");
    SegmentBuilder.Previous prev = new SegmentBuilder.Previous(1, first.digest());
    SegmentBuilder.Built skip =
        SegmentBuilder.build(
            rows, 4, rows.size(), Optional.of(prev), rig.basis, List.of(), rig.k1, Rig.T0);
    assertThat(record(skip)).isEqualTo("CHECKPOINT_CONFLICT");
    // Records the database does not hold (a rewritten head), and a range past the head.
    List<StoredRecord> forged = new ArrayList<>(rows);
    StoredRecord last = forged.getLast();
    forged.set(
        forged.size() - 1,
        new StoredRecord(
            TENANT,
            "TASK",
            TASK,
            last.seq(),
            last.prevHash(),
            "sha256:" + "9".repeat(64),
            last.type(),
            last.body()));
    SegmentBuilder.Built rewritten =
        SegmentBuilder.build(
            forged, 3, forged.size(), Optional.of(prev), rig.basis, List.of(), rig.k1, Rig.T0);
    assertThat(record(rewritten)).isEqualTo("RECORDS_MISMATCH");
    List<StoredRecord> longer = new ArrayList<>(rows);
    longer.add(
        new StoredRecord(
            TENANT, "TASK", TASK, rows.size() + 1, last.hash(), last.hash(), "X", "{}"));
    SegmentBuilder.Built beyond =
        SegmentBuilder.build(
            longer, 3, longer.size(), Optional.of(prev), rig.basis, List.of(), rig.k1, Rig.T0);
    assertThat(record(beyond)).isEqualTo("RANGE_INVALID");
    // Not canonical.
    byte[] spaced =
        (CanonicalJson.string(first.checkpoint()) + " ").getBytes(StandardCharsets.UTF_8);
    assertThat(call("select fuzegate.record_evidence_checkpoint(?, ?)", spaced, signature(first)))
        .isEqualTo("NOT_CANONICAL");
    // The legitimate continuation is accepted; recorded checkpoints are immutable even for the
    // owner.
    SegmentBuilder.Built second =
        SegmentBuilder.build(
            rows, 3, rows.size(), Optional.of(prev), rig.basis, List.of(), rig.k1, Rig.T0);
    assertThat(record(second)).isEqualTo("RECORDED");
    assertThat(sqlState(DbRole.MIGRATOR, "update fuzegate.evidence_checkpoints set key_id = 'x'"))
        .isEqualTo(INSUFFICIENT_PRIVILEGE);
    assertThat(sqlState(DbRole.MIGRATOR, "delete from fuzegate.evidence_checkpoints"))
        .isEqualTo(INSUFFICIENT_PRIVILEGE);
  }

  private String record(SegmentBuilder.Built b) throws SQLException {
    return call(
        "select fuzegate.record_evidence_checkpoint(?, ?)",
        CanonicalJson.bytes(b.checkpoint()),
        signature(b));
  }

  private static String signature(SegmentBuilder.Built b) {
    return ((dev.fuzegate.contracts.json.JsonString) b.signature().get("value").orElseThrow())
        .value();
  }

  private String call(String sql, Object... args) throws SQLException {
    return (String) query(DbRole.EVIDENCE, sql, args).getFirst().values().iterator().next();
  }

  @Test
  @Tag("AT-EVID-03")
  @Tag("AT-EVID-04")
  @Tag("TINV-11")
  void aRealJournalExportsIsWitnessedAndVerifiesAndLagIsReported() throws Exception {
    database("export");
    createTask();
    World w = new World();
    EvidenceExporter.Report first = w.exporter(true).exportTenant(TENANT);
    assertThat(first.ok()).as(first.toString()).isTrue();
    assertThat(first.payloadsSealed()).isEqualTo(2);
    assertThat(first.destination()).isEqualTo("LOCAL_TEST_DOUBLE_NOT_WORM");
    EvidenceVerifier.Result r = w.verify(Optional.of(w.releasedKeys()));
    assertThat(r.failures()).isEmpty();
    assertThat(r.verdict()).isEqualTo(Verdict.VERIFIED_TO_WITNESSED_HEAD);
    String report = CanonicalJson.string(r.report());
    assertThat(report)
        .contains("\"scope_sources\":[\"CONTRACT_VERIFIED\"]")
        .contains("\"final_lifecycle_state\":\"PAUSED\"")
        .contains("DECRYPTED_AND_MATCHED")
        .doesNotContain(CONTRACT.objective());
    // Idempotent: nothing new is recorded or written.
    EvidenceExporter.Report again = w.exporter(true).exportTenant(TENANT);
    assertThat(again.streams())
        .allMatch(s -> s.checkpointsRecorded() == 0 && s.segmentsWritten() == 0);

    // The task resumes; the export runs while the witness is unreachable: lag, not completeness.
    move("PAUSED", "ACTIVE", 4, "OPERATOR_RESUME");
    w.exporter(false).exportTenant(TENANT);
    EvidenceVerifier.Result lagging = w.verify(Optional.empty());
    assertThat(lagging.verdict()).isEqualTo(Verdict.VERIFIED_WITH_WITNESS_LAG);
    assertThat(CanonicalJson.string(lagging.report())).contains("\"lag_checkpoints\":1");
    // The next run catches the witness up.
    w.exporter(true).exportTenant(TENANT);
    assertThat(w.verify(Optional.empty()).verdict()).isEqualTo(Verdict.VERIFIED_TO_WITNESSED_HEAD);
    RetentionCheck.Result retention = RetentionCheck.verify(w.sink, Duration.ofDays(2555), Rig.T0);
    assertThat(retention.passed()).isTrue();
    assertThat(retention.providerVerified()).isFalse();
  }

  @Test
  void unauthorizedOrUnreviewedErasureIsRefusedAndChangesNothing() throws Exception {
    database("erasure_refused");
    createTask();
    humans();
    ErasureWorkflow erasure = new ErasureWorkflow(() -> connect(DbRole.PRIVACY), new Rig(tmp).keys);
    String payload = objectivePayload();
    assertThat(erasure.request("req-1", TENANT, payload, "SUBJECT_REQUEST", human("3", true)))
        .isEqualTo("NOT_AUTHORIZED");
    assertThat(erasure.request("req-1", TENANT, payload, "SUBJECT_REQUEST", human("1", false)))
        .isEqualTo("MFA_REQUIRED");
    assertThat(
            erasure.request("req-1", "tenant-other", payload, "SUBJECT_REQUEST", human("1", true)))
        .isEqualTo("NOT_AUTHORIZED");
    assertThat(erasure.request("req-1", TENANT, payload, "SUBJECT_REQUEST", human("1", true)))
        .isEqualTo("REQUESTED");
    assertThat(erasure.request("req-2", TENANT, payload, "SUBJECT_REQUEST", human("1", true)))
        .isEqualTo("ALREADY_REQUESTED");
    assertThat(erasure.review("req-1", TENANT, true, human("1", true)))
        .isEqualTo("REVIEWER_IS_REQUESTER");
    assertThat(erasure.review("req-1", TENANT, true, human("3", true))).isEqualTo("NOT_AUTHORIZED");
    assertThat(erasure.review("req-1", TENANT, true, human("2", false))).isEqualTo("MFA_REQUIRED");
    assertThat(erasure.execute("req-1", TENANT).database()).isEqualTo("NOT_APPROVED");
    assertThat(erasure.review("req-1", TENANT, false, human("2", true))).isEqualTo("REJECTED");
    assertThat(erasure.execute("req-1", TENANT).database()).isEqualTo("NOT_APPROVED");
    // A rejected request stays rejected, even for the owner.
    assertThat(
            sqlState(
                DbRole.MIGRATOR,
                "update fuzegate.evidence_erasure_requests set state = 'APPROVED'"
                    + " where request_id = 'req-1'"))
        .isNotEqualTo("OK");
    // A suspended reviewer cannot approve a new request.
    assertThat(erasure.request("req-3", TENANT, payload, "SUBJECT_REQUEST", human("1", true)))
        .isEqualTo("REQUESTED");
    owner("update fuzegate.human_identities set status = 'SUSPENDED' where subject = 's-2'");
    assertThat(erasure.review("req-3", TENANT, true, human("2", true))).isEqualTo("NOT_AUTHORIZED");
    // The payload is untouched and the refusals left the request trail in the evidence.
    assertThat(
            query(
                    DbRole.MIGRATOR,
                    "select content is not null as present from fuzegate.evidence_payloads"
                        + " where payload_digest = ?",
                    payload)
                .getFirst())
        .containsEntry("present", true);
    assertThat(
            query(
                    DbRole.MIGRATOR,
                    "select record_type from fuzegate.evidence_records where task_id = ?"
                        + " and record_type like 'EVIDENCE_%' order by seq",
                    TASK)
                .stream()
                .map(r -> r.get("record_type"))
                .toList())
        .containsExactly(
            "EVIDENCE_ERASURE_REQUESTED",
            "EVIDENCE_ERASURE_REJECTED",
            "EVIDENCE_ERASURE_REQUESTED");
  }

  @Test
  @Tag("AT-EVID-03")
  @Tag("INV-13")
  void reviewedErasureRemovesTheCopiesItReachesAndTheChainStillVerifies() throws Exception {
    database("erasure");
    createTask();
    humans();
    World w = new World();
    assertThat(w.exporter(true).exportTenant(TENANT).ok()).isTrue();
    // An auditor was given the key before the erasure: a copy outside FuzeGate's control.
    byte[] retainedKeys = w.releasedKeys();
    String payload = objectivePayload();
    ErasureWorkflow erasure = new ErasureWorkflow(() -> connect(DbRole.PRIVACY), w.rig.keys);
    assertThat(erasure.request("req-9", TENANT, payload, "SUBJECT_REQUEST", human("1", true)))
        .isEqualTo("REQUESTED");
    assertThat(erasure.review("req-9", TENANT, true, human("2", true))).isEqualTo("APPROVED");
    ErasureWorkflow.Execution done = erasure.execute("req-9", TENANT);
    assertThat(done.database()).isEqualTo("EXECUTED");
    assertThat(done.keyDestroyed()).isTrue();
    assertThat(done.releasedCopies()).isEqualTo(1);
    assertThat(done.confirmation()).isEqualTo("KEY_DESTROYED");
    assertThat(erasure.execute("req-9", TENANT).confirmation()).isEqualTo("ALREADY_CONFIRMED");

    // The database copy is gone; the digest and every record remain.
    assertThat(
            query(
                    DbRole.MIGRATOR,
                    "select content is null as erased from fuzegate.evidence_payloads"
                        + " where payload_digest = ?",
                    payload)
                .getFirst())
        .containsEntry("erased", true);
    List<Map<String, Object>> events =
        query(
            DbRole.MIGRATOR,
            "select record_type, convert_from(body, 'UTF8') as body from fuzegate.evidence_records"
                + " where task_id = ? and record_type like 'EVIDENCE_%' order by seq",
            TASK);
    assertThat(events.stream().map(e -> e.get("record_type")).toList())
        .containsExactly(
            "EVIDENCE_ERASURE_REQUESTED",
            "EVIDENCE_ERASURE_APPROVED",
            "EVIDENCE_PAYLOAD_ERASED",
            "EVIDENCE_PAYLOAD_KEY_DESTROYED");
    assertThat((String) events.get(2).get("body"))
        .contains("\"database_copy\":\"CONTENT_REMOVED\"")
        .contains("\"backup_copies\":\"RETAINED_UNTIL_BACKUP_EXPIRY\"")
        .contains("\"contract_copy\":\"RETAINED_IN_IMMUTABLE_CONTRACT\"")
        .contains("\"requested_by\":\"user-privacy-1\"")
        .contains("\"reviewed_by\":\"user-privacy-2\"");
    assertThat((String) events.get(3).get("body")).contains("\"disclosed_key_copies\":1");
    // The erasure record is as immutable as any other; retention did not change.
    assertThat(sqlState(DbRole.MIGRATOR, "delete from fuzegate.evidence_erasure_requests"))
        .isEqualTo(INSUFFICIENT_PRIVILEGE);
    assertThat(
            query(DbRole.MIGRATOR, "select retention_days from fuzegate.evidence_settings")
                .getFirst())
        .containsEntry("retention_days", 2555);

    // Export the erasure records and verify: integrity holds, the payload is honestly unavailable.
    EvidenceExporter.Report after = w.exporter(true).exportTenant(TENANT);
    assertThat(after.ok()).isTrue();
    EvidenceVerifier.Result fresh = w.verify(Optional.of(w.releasedKeys()));
    assertThat(fresh.failures()).isEmpty();
    assertThat(fresh.verdict()).isEqualTo(Verdict.VERIFIED_TO_WITNESSED_HEAD);
    assertThat(CanonicalJson.string(fresh.report()))
        .contains("\"TASK_OBJECTIVE:" + payload + "\":\"ERASED_KEY_DESTROYED\"")
        .contains("\"scope_sources\":[\"EXPORTER_ATTESTED\"]");
    // Destroying the key did not erase the copy an auditor still holds: the verifier says so.
    EvidenceVerifier.Result retained = w.verify(Optional.of(retainedKeys));
    assertThat(retained.failures()).isEmpty();
    assertThat(CanonicalJson.string(retained.report()))
        .contains(
            "\"TASK_OBJECTIVE:" + payload + "\":\"DECRYPTED_WITH_A_RETAINED_KEY_AFTER_ERASURE\"");
    assertThat(Crypto.sha256Hex(retainedKeys)).isNotEqualTo(Crypto.sha256Hex(w.releasedKeys()));
  }
}
