package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.evidence.EvidenceChain;
import dev.fuzegate.domain.evidence.EvidenceRecord;
import dev.fuzegate.e2e.DispatchHarness.Committed;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.testing.DbRole;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C2 on evidence produced by the real flows (approval, commit, dispatch, a lost provider
 * response, recovery, a pause): no application role can read, write, rewrite, delete, truncate,
 * re-trigger or re-own the journal, call its append functions or escalate to the owner; the journal
 * is byte-identical afterwards. A copy of the stored chain, corrupted in each way an operator or
 * intruder could, is detected at the damaged record, or against the independently kept head where
 * the damage is a consistent rewrite (INV-13: a valid prefix is not completeness).
 */
@Tag("AT-EVID-01")
@Tag("ADV-15")
@Tag("INV-13")
class EvidenceIntegrityIT {

  private static final String CUSTOMER = DispatchHarness.CUSTOMER;
  private static final String INSUFFICIENT_PRIVILEGE = "42501";

  private DispatchHarness h;
  private ControlPlane control;

  @AfterEach
  void close() throws Exception {
    if (control != null) {
      control.close();
    }
    if (h != null) {
      h.close();
    }
  }

  /** A task stream with successes, an UNKNOWN outcome, a cancellation and a pause. */
  private TaskContract realChain(String name) throws Exception {
    h = new DispatchHarness(name, true);
    control = new ControlPlane(h);
    List<String> orders = h.world.orders(3, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);
    var p = h.pending(task, orders.get(0), 2_000);
    assertThat(control.approve(p).statusCode()).isEqualTo(200);
    var r = h.ready(p);
    h.commit(r);
    assertThat(h.dispatcher().dispatch(r.order())).isInstanceOf(DispatchResult.Dispatched.class);
    Committed lost = h.committed(task, orders.get(1), 2_000, true);
    try (ProviderProxy proxy = new ProviderProxy(h.world.p.provider.baseUrl())) {
      proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
      assertThat(
              h.dispatcher(
                      DispatchHarness.EXECUTOR,
                      proxy.baseUrl(),
                      h.credentials(h.credentialFile),
                      null,
                      Clock.systemUTC())
                  .dispatch(lost.order()))
          .isInstanceOf(DispatchResult.Dispatched.class);
    }
    Committed cancelled = h.committed(task, orders.get(2), 2_000, true);
    assertThat(control.pause(task).statusCode()).isEqualTo(200);
    assertThat(h.recovery().sweep(10))
        .containsEntry(cancelled.order().intent().id().value(), DispatchRecovery.Outcome.ABANDONED);
    h.assertChainValid(task);
    return task;
  }

  private String sqlState(DbRole role, String sql) {
    try (Connection c = h.world.connect(role)) {
      c.setAutoCommit(false);
      try (Statement s = c.createStatement()) {
        s.execute(sql);
        c.rollback();
        return "ACCEPTED";
      }
    } catch (SQLException e) {
      return e.getSQLState();
    }
  }

  private List<Map<String, Object>> journal() throws SQLException {
    return h.world.query(
        "select tenant_id, stream_kind, stream_id, seq, prev_hash, record_hash, record_type,"
            + " encode(body, 'hex') as body from fuzegate.evidence_records"
            + " order by tenant_id, stream_kind, stream_id, seq");
  }

  @Test
  @Tag("AT-ROOT-01")
  void noApplicationRoleCanTamperWithTheJournalOfARealDispatch() throws Exception {
    TaskContract task = realChain("c2_evidence_roles");
    List<Map<String, Object>> before = journal();
    List<Map<String, Object>> heads =
        h.world.query("select * from fuzegate.evidence_streams order by 1, 2, 3");
    String tenant = B2World.TENANT;
    List<String> attempts =
        List.of(
            "select count(*) from fuzegate.evidence_records",
            "select count(*) from fuzegate.evidence_streams",
            "select count(*) from fuzegate.evidence_payloads",
            "insert into fuzegate.evidence_records default values",
            "update fuzegate.evidence_records set record_type = record_type",
            "delete from fuzegate.evidence_records",
            "truncate fuzegate.evidence_records",
            "update fuzegate.evidence_streams set head_seq = head_seq - 1",
            "delete from fuzegate.evidence_streams",
            "delete from fuzegate.evidence_payloads",
            "update fuzegate.evidence_settings set hash_domain = hash_domain",
            "alter table fuzegate.evidence_records disable trigger user",
            "alter table fuzegate.evidence_records owner to current_user",
            "create trigger zz_c2 before insert on fuzegate.evidence_records"
                + " for each row execute function fuzegate.forbid_mutation()",
            "create rule zz_c2 as on insert to fuzegate.evidence_records do instead nothing",
            "comment on table fuzegate.evidence_records is 'c2'",
            "drop table fuzegate.evidence_records",
            "lock table fuzegate.evidence_records in access exclusive mode",
            "create table fuzegate.zz_c2_shadow (x integer)",
            "select fuzegate.append_evidence('"
                + tenant
                + "', 'TASK', '"
                + task.taskId().value()
                + "', 'FORGED', '{}'::jsonb)",
            "select fuzegate.append_bound_evidence('"
                + tenant
                + "', '"
                + task.taskId().value()
                + "', 'FORGED', '{}'::jsonb)",
            "set role fuzegate_migrator",
            "set session_replication_role = replica");
    Map<String, Map<String, String>> outcomes = new LinkedHashMap<>();
    for (DbRole role : List.of(DbRole.BROKER, DbRole.EXECUTOR, DbRole.CONTROL, DbRole.SUPERVISOR)) {
      Map<String, String> byStatement = new LinkedHashMap<>();
      for (String sql : attempts) {
        String state = sqlState(role, sql);
        byStatement.put(sql, state);
        assertThat(state).as(role + ": " + sql).isEqualTo(INSUFFICIENT_PRIVILEGE);
      }
      outcomes.put(role.roleName(), byStatement);
    }
    // The journal and every head are exactly as they were, and still verify.
    assertThat(journal()).isEqualTo(before);
    assertThat(h.world.query("select * from fuzegate.evidence_streams order by 1, 2, 3"))
        .isEqualTo(heads);
    h.assertChainValid(task);
    h.world.evidence(
        "evidence-roles",
        Map.of(
            "records",
            before.size(),
            "statements_per_role",
            attempts.size(),
            "outcomes",
            outcomes));
  }

  // ------------------------------------------------------------------------------ the copy

  /**
   * One stored stream, copied by the owning role into a separate plain table of the disposable
   * scenario database (it grants no temporary tables), which the corruption {@code c2_copy} is
   * applied to; the journal itself is never touched. Read back as an auditor would, then dropped.
   */
  private List<EvidenceRecord> corruptedCopy(TaskContract task, String... corruption)
      throws SQLException {
    String table = "fuzegate.zz_c2_copy";
    try (Connection c = h.world.connect(DbRole.MIGRATOR);
        Statement s = c.createStatement()) {
      s.execute("drop table if exists " + table);
      s.execute(
          "create table "
              + table
              + " as select tenant_id, stream_kind, stream_id, seq,"
              + " prev_hash, record_hash, record_type, convert_from(body, 'UTF8') as body"
              + " from fuzegate.evidence_records where tenant_id = '"
              + B2World.TENANT
              + "' and stream_kind = 'TASK' and stream_id = '"
              + task.taskId().value()
              + "'");
      try {
        for (String sql : corruption) {
          s.execute(sql.replace("c2_copy", table));
        }
        return readBack(c, table);
      } finally {
        s.execute("drop table " + table);
      }
    }
  }

  private static List<EvidenceRecord> readBack(Connection c, String table) throws SQLException {
    List<EvidenceRecord> out = new ArrayList<>();
    try (PreparedStatement q =
            c.prepareStatement(
                "select tenant_id, stream_kind, stream_id, seq, prev_hash, record_hash,"
                    + " record_type, body from "
                    + table
                    + " order by seq, ctid");
        ResultSet rows = q.executeQuery()) {
      while (rows.next()) {
        out.add(
            new EvidenceRecord(
                rows.getString(1),
                rows.getString(2),
                rows.getString(3),
                rows.getLong(4),
                rows.getString(5),
                rows.getString(6),
                rows.getString(7),
                rows.getString(8)));
      }
    }
    return out;
  }

  private EvidenceChain.Head head(TaskContract task) throws SQLException {
    Map<String, Object> row =
        h.world
            .query(
                "select head_seq, head_hash from fuzegate.evidence_streams"
                    + " where tenant_id = ? and stream_kind = 'TASK' and stream_id = ?",
                B2World.TENANT,
                task.taskId().value())
            .get(0);
    return new EvidenceChain.Head(
        ((Number) row.get("head_seq")).longValue(), (String) row.get("head_hash"));
  }

  /**
   * Rewrites records from {@code from} on, recomputing every hash and link with the real domain.
   */
  private List<EvidenceRecord> consistentRewrite(
      List<EvidenceRecord> records, long from, UnaryOperator<String> edit) throws SQLException {
    String domain =
        (String)
            h.world
                .query("select hash_domain from fuzegate.evidence_settings")
                .get(0)
                .get("hash_domain");
    List<EvidenceRecord> out = new ArrayList<>();
    String prev = null;
    for (EvidenceRecord r : records) {
      if (r.seq() < from) {
        out.add(r);
        prev = r.recordHash();
        continue;
      }
      String body =
          r.body()
              .replace("\"prev_hash\":\"" + r.prevHash() + "\"", "\"prev_hash\":\"" + prev + "\"");
      if (r.seq() == from) {
        body = edit.apply(body);
      }
      String hash =
          (String)
              h.world
                  .query(
                      "select fuzegate.record_digest(?, convert_to(?, 'UTF8')) as h", domain, body)
                  .get(0)
                  .get("h");
      out.add(
          new EvidenceRecord(
              r.tenant(), r.streamKind(), r.streamId(), r.seq(), prev, hash, r.recordType(), body));
      prev = hash;
    }
    return out;
  }

  @Test
  @Tag("AT-EVID-02")
  void everyCorruptionOfACopiedRealChainIsDetected() throws Exception {
    TaskContract task = realChain("c2_evidence_copy");
    EvidenceChain.Head head = head(task);
    List<EvidenceRecord> copy = corruptedCopy(task);
    assertThat(EvidenceChain.verify(copy, Optional.of(head)))
        .isInstanceOf(EvidenceChain.Valid.class);
    int n = copy.size();
    assertThat(n).isGreaterThan(20);
    long k = n / 2; // a record in the middle
    // A reason code in the middle record, replaced in place (same length, still canonical).
    String reason = "\"reason_code\":\"";
    EvidenceRecord middle = copy.get((int) k - 1);
    int at = middle.body().indexOf(reason) + reason.length();
    assertThat(at).isGreaterThan(reason.length());
    String flipped =
        middle.body().substring(0, at)
            + (middle.body().charAt(at) == 'X' ? 'Y' : 'X')
            + middle.body().substring(at + 1);

    record Case(String name, List<EvidenceRecord> records, Optional<EvidenceChain.Head> head) {}
    List<Case> cases = new ArrayList<>();
    cases.add(
        new Case(
            "body byte changed",
            corruptedCopy(
                task,
                "update c2_copy set body = '" + flipped.replace("'", "''") + "' where seq = " + k),
            Optional.of(head)));
    cases.add(
        new Case(
            "record type column changed",
            corruptedCopy(task, "update c2_copy set record_type = 'FORGED' where seq = " + k),
            Optional.of(head)));
    cases.add(
        new Case(
            "record deleted from the middle",
            corruptedCopy(task, "delete from c2_copy where seq = " + k),
            Optional.of(head)));
    cases.add(
        new Case(
            "record duplicated",
            corruptedCopy(task, "insert into c2_copy select * from c2_copy where seq = " + k),
            Optional.of(head)));
    cases.add(
        new Case(
            "previous hash column changed",
            corruptedCopy(
                task,
                "update c2_copy set prev_hash = 'sha256:' || repeat('1', 64) where seq = " + k),
            Optional.of(head)));
    cases.add(
        new Case(
            "record hash column changed",
            corruptedCopy(
                task,
                "update c2_copy set record_hash = 'sha256:' || repeat('2', 64) where seq = " + k),
            Optional.of(head)));
    cases.add(
        new Case(
            "moved to another tenant",
            corruptedCopy(task, "update c2_copy set tenant_id = 'tenant-globex' where seq = " + k),
            Optional.of(head)));
    cases.add(
        new Case(
            "tail truncated",
            corruptedCopy(task, "delete from c2_copy where seq = " + n),
            Optional.of(head)));
    List<EvidenceRecord> swapped = new ArrayList<>(copy);
    swapped.set((int) k - 1, copy.get((int) k));
    swapped.set((int) k, copy.get((int) k - 1));
    cases.add(new Case("two records reordered", swapped, Optional.of(head)));
    List<EvidenceRecord> ownHash = consistentRewrite(copy, k, b -> flipped).subList(0, (int) k);
    List<EvidenceRecord> ownHashThenRest = new ArrayList<>(ownHash);
    ownHashThenRest.addAll(copy.subList((int) k, n));
    cases.add(
        new Case("body changed and its own hash recomputed", ownHashThenRest, Optional.of(head)));
    List<EvidenceRecord> rewritten = consistentRewrite(copy, k, b -> flipped);
    cases.add(
        new Case(
            "suffix rewritten consistently, checked against the head",
            rewritten,
            Optional.of(head)));

    Map<String, Object> results = new LinkedHashMap<>();
    for (Case c : cases) {
      EvidenceChain.Verification v = EvidenceChain.verify(c.records(), c.head());
      assertThat(v).as(c.name()).isInstanceOf(EvidenceChain.Broken.class);
      EvidenceChain.Broken broken = (EvidenceChain.Broken) v;
      if (!c.name().startsWith("tail") && !c.name().startsWith("suffix")) {
        // Detected at the damaged record (or the one that follows a changed hash).
        assertThat(broken.seq()).as(c.name()).isBetween(k, k + 1);
        assertThat(broken.validPrefix()).as(c.name()).isLessThanOrEqualTo((int) k);
      }
      results.put(c.name(), broken.failure() + " at " + broken.seq());
    }
    // INV-13: without an independently kept head, a truncated or consistently rewritten chain is
    // indistinguishable from a genuine one; Phase 14's external witness keeps that head.
    assertThat(EvidenceChain.verify(rewritten)).isInstanceOf(EvidenceChain.Valid.class);
    assertThat(
            EvidenceChain.verify(
                corruptedCopy(task, "delete from c2_copy where seq = " + n), Optional.empty()))
        .isInstanceOf(EvidenceChain.Valid.class);
    // The journal itself is untouched and still verifies.
    h.assertChainValid(task);
    results.put("records", n);
    results.put("rewrite_without_head", "VALID (undetectable without the head, INV-13)");
    h.world.evidence("copied-chain", results);
  }
}
