package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.OutcomeReceipt;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ReceiptId;
import dev.fuzegate.contracts.model.ReceiptSource;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.e2e.DispatchHarness.Committed;
import dev.fuzegate.testing.DbRole;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The V10 dispatch fence on its own, called as the executor's database role (TINV-12, AT-TASK-26):
 * it is the ordering point, so each change that commits after the executor's Java checks but before
 * the fence (pause, amendment, released reservation, revoked assignment, invalidated approval,
 * newer policy, ended run, moved or halted kill state) is refused there, and the action stays
 * INTENT_COMMITTED. The fence admits one dispatch per action, and an outcome is recorded once by
 * the executor that fenced it, with a receipt that describes exactly that dispatch.
 */
@Tag("TINV-12")
@Tag("AT-TASK-26")
@Tag("GNG-07")
class DispatchFenceIT {

  private DispatchHarness h;

  @AfterEach
  void close() throws Exception {
    if (h != null) {
      h.close();
    }
  }

  /** The claim this test's worker holds per intent (Phase 9: the fence needs the current one). */
  private final Map<String, DispatchHarness.SqlClaim> claims = new LinkedHashMap<>();

  private DispatchHarness.SqlClaim claimOf(Committed c) throws SQLException {
    String intent = c.order().intent().id().value();
    DispatchHarness.SqlClaim claim = claims.get(intent);
    if (claim == null) {
      claim = h.sqlClaim(intent, "worker-fence-it");
      claims.put(intent, claim);
    }
    return claim;
  }

  private String fence(Committed c, String executor, String envelopeDigest) throws SQLException {
    return fence(c, executor, envelopeDigest, claimOf(c));
  }

  private String fence(
      Committed c, String executor, String envelopeDigest, DispatchHarness.SqlClaim claim)
      throws SQLException {
    ExecutionEnvelope e = c.order().intent().envelope();
    try (Connection conn = h.world.connect(DbRole.EXECUTOR);
        PreparedStatement s =
            conn.prepareStatement(
                "select fuzegate.fence_executor_dispatch(?, ?, ?, ?, ?, ?, ?, ?)")) {
      s.setString(1, c.order().intent().id().value());
      s.setString(2, executor);
      s.setString(3, envelopeDigest);
      s.setLong(4, e.state().killGeneration());
      s.setLong(5, e.state().policy().revision());
      s.setString(6, e.state().policy().bundleDigest().value());
      s.setString(7, claim.owner());
      s.setLong(8, claim.token());
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        return rows.getString(1);
      }
    }
  }

  private String fence(Committed c) throws SQLException {
    return fence(
        c, DispatchHarness.EXECUTOR.value(), c.order().intent().envelope().digest().value());
  }

  private String record(Committed c, String executor, OutcomeReceipt receipt) throws SQLException {
    return record(c, executor, receipt.outcome().wire(), receipt.source().wire(), receipt);
  }

  private String record(
      Committed c, String executor, String outcome, String source, OutcomeReceipt receipt)
      throws SQLException {
    try (Connection conn = h.world.connect(DbRole.EXECUTOR);
        PreparedStatement s =
            conn.prepareStatement("select fuzegate.record_executor_outcome(?, ?, ?, ?, ?, ?)")) {
      s.setString(1, c.order().intent().id().value());
      s.setString(2, executor);
      s.setString(3, outcome);
      s.setString(4, source);
      s.setString(5, receipt.id().value());
      s.setBytes(6, CanonicalJson.bytes(receipt.toJson()));
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        return rows.getString(1);
      }
    }
  }

  private static OutcomeReceipt receipt(
      Committed c, ExecutionOutcome outcome, ReceiptSource source) {
    ExecutionEnvelope e = c.order().intent().envelope();
    return new OutcomeReceipt(
        new ReceiptId("rcp-" + UUID.randomUUID()),
        c.order().intent().id(),
        e.actionId(),
        e.actionDigest(),
        e.tenant(),
        e.task(),
        e.state().taskLifecycleGeneration(),
        outcome,
        source,
        Optional.empty(),
        Optional.empty(),
        Optional.empty(),
        Instant.now().truncatedTo(ChronoUnit.MILLIS));
  }

  @Test
  void theFenceRefusesEveryChangeThatCommittedAfterTheExecutorsChecks() throws Exception {
    h = new DispatchHarness("p8_fence", true);
    List<String> orders = h.world.orders(12, 9_000, DispatchHarness.CUSTOMER);
    Map<String, String> outcomes = new LinkedHashMap<>();
    int[] next = {0};
    java.util.function.Supplier<Committed> fresh =
        () -> {
          try {
            String order = orders.get(next[0]++);
            return h.committed(h.task(List.of(order)), order, 2_000, true);
          } catch (SQLException e) {
            throw new IllegalStateException(e);
          }
        };
    List<Committed> refused = new java.util.ArrayList<>();

    Committed paused = fresh.get();
    h.world.owner(
        "update fuzegate.tasks set lifecycle_state = 'PAUSED', lifecycle_generation = 3"
            + " where task_id = ?",
        paused.prepared().action().task().taskId().value());
    outcomes.put("paused", fence(paused));
    refused.add(paused);

    Committed amended = fresh.get();
    TaskContract bound =
        TaskFixture.contract(
            TaskFixture.template(new dev.fuzegate.contracts.model.TenantId(B2World.TENANT)),
            amended.prepared().action().task().taskId(),
            2,
            new dev.fuzegate.contracts.model.TenantId(B2World.TENANT),
            List.of(amended.orderId()),
            TaskFixture.ceilings(40_000, 10_000, 10),
            Instant.now().minusSeconds(3_600).truncatedTo(ChronoUnit.MILLIS),
            86_400 * 2L,
            dev.fuzegate.contracts.model.TaskActor.of(
                dev.fuzegate.contracts.model.TaskActorType.AUTHORIZED_HUMAN, "user-author-01"),
            DispatchHarness.CUSTOMER);
    h.world.owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, 2, ?, ?, ?, 'SANDBOX', ?)",
        bound.taskId().value(),
        B2World.TENANT,
        bound.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        CanonicalJson.bytes(bound.toJson()));
    h.world.owner(
        "update fuzegate.tasks set current_contract_version = 2, lifecycle_generation = 3"
            + " where task_id = ?",
        bound.taskId().value());
    outcomes.put("amended", fence(amended));
    refused.add(amended);

    // A reservation cannot be released under a committed intent (the ledger refuses), but it can
    // run past its time to live.
    Committed released = fresh.get();
    try (Connection owner = h.world.connect(DbRole.MIGRATOR)) {
      B2World.exec(owner, "alter table fuzegate.reservations disable trigger user");
      try {
        B2World.exec(
            owner,
            "update fuzegate.reservations set expires_at = now() - interval '1 minute'"
                + " where action_id = ?",
            released.actionId());
      } finally {
        B2World.exec(owner, "alter table fuzegate.reservations enable trigger user");
      }
    }
    outcomes.put("reservation-expired", fence(released));
    refused.add(released);

    Committed unbound = fresh.get();
    h.world.owner(
        "update fuzegate.task_bindings set revoked_at = now() where task_id = ?",
        unbound.prepared().action().task().taskId().value());
    outcomes.put("assignment-revoked", fence(unbound));
    refused.add(unbound);

    Committed invalidated = fresh.get();
    h.world.owner(
        "update fuzegate.approval_requests set status = 'INVALIDATED',"
            + " status_reason = 'TASK_VERSION_CHANGED' where action_id = ?",
        invalidated.actionId());
    outcomes.put("approval-invalidated", fence(invalidated));
    refused.add(invalidated);

    Committed other = fresh.get();
    outcomes.put(
        "wrong-executor",
        fence(other, "executor-other-02", other.order().intent().envelope().digest().value()));
    outcomes.put(
        "envelope-digest",
        fence(other, DispatchHarness.EXECUTOR.value(), "sha256:" + "0".repeat(64)));
    refused.add(other);

    Committed policy = fresh.get();
    Map<String, Object> active =
        h.world
            .query(
                "select revision, bundle_digest from fuzegate.policy_activations"
                    + " where tenant_id = ? order by revision desc limit 1",
                B2World.TENANT)
            .get(0);
    Committed run = fresh.get();
    Committed killed = fresh.get();
    h.world.owner(
        "insert into fuzegate.policy_activations (tenant_id, environment, revision, bundle_digest,"
            + " change_class) values (?, 'SANDBOX', ?, ?, 'NARROWING')",
        B2World.TENANT,
        ((Number) active.get("revision")).longValue() + 1,
        (String) active.get("bundle_digest"));
    outcomes.put("policy-newer", fence(policy));
    refused.add(policy);
    h.world.owner(
        "update fuzegate.runs set status = 'ENDED', ended_at = now() where run_id = ?",
        DispatchHarness.RUN);
    outcomes.put("run-ended", fence(run));
    refused.add(run);
    h.world.owner(
        "update fuzegate.kill_switches set generation = 1, reason_code = 'REISSUED'"
            + " where tenant_id = ?",
        B2World.TENANT);
    outcomes.put("kill-generation-moved", fence(killed));
    h.world.owner(
        "update fuzegate.kill_switches set generation = 2, state = 'HALTED',"
            + " reason_code = 'OPERATOR_HALT' where tenant_id = ?",
        B2World.TENANT);
    outcomes.put("halted", fence(killed));
    refused.add(killed);

    assertThat(outcomes)
        .containsExactly(
            Map.entry("paused", "TASK_NOT_ACTIVE"),
            Map.entry("amended", "TASK_STALE"),
            Map.entry("reservation-expired", "RESERVATION_NOT_HELD"),
            Map.entry("assignment-revoked", "ASSIGNMENT_REVOKED"),
            Map.entry("approval-invalidated", "GRANT_NOT_CURRENT"),
            Map.entry("wrong-executor", "GRANT_NOT_CURRENT"),
            Map.entry("envelope-digest", "ENVELOPE_MISMATCH"),
            Map.entry("policy-newer", "POLICY_STALE"),
            Map.entry("run-ended", "RUN_NOT_ACTIVE"),
            Map.entry("kill-generation-moved", "KILL_GENERATION_STALE"),
            Map.entry("halted", "KILLED"));
    for (Committed c : refused) {
      assertThat(h.actionState(c.actionId())).isEqualTo("INTENT_COMMITTED");
    }
    assertThat(h.world.single("select count(*) from fuzegate.executor_dispatches")).isZero();
    h.world.evidence("fence-refusals", Map.of("refusals", outcomes.toString()));
  }

  @Test
  void theFenceAdmitsOneDispatchAndOutcomesAreRecordedOnce() throws Exception {
    h = new DispatchHarness("p8_fence_once", true);
    List<String> orders = h.world.orders(1, 9_000, DispatchHarness.CUSTOMER);
    Committed c = h.committed(h.task(orders), orders.get(0), 2_000, true);
    OutcomeReceipt none =
        receipt(c, ExecutionOutcome.FAILED_NO_EFFECT, ReceiptSource.EXECUTOR_PRE_SEND_CHECK);

    assertThat(record(c, DispatchHarness.EXECUTOR.value(), none)).isEqualTo("NOT_FENCED");
    // Phase 9: only the current claim fences. No claim, a guessed token, another owner: refused.
    String digest = c.order().intent().envelope().digest().value();
    String intent = c.order().intent().id().value();
    String executor = DispatchHarness.EXECUTOR.value();
    assertThat(fence(c, executor, digest, new DispatchHarness.SqlClaim(intent, "worker-x", 1)))
        .isEqualTo("CLAIM_STALE");
    DispatchHarness.SqlClaim claim = claimOf(c);
    assertThat(fence(c, executor, digest, new DispatchHarness.SqlClaim(intent, "worker-x", 1)))
        .isEqualTo("CLAIM_STALE");
    assertThat(
            fence(
                c,
                executor,
                digest,
                new DispatchHarness.SqlClaim(intent, claim.owner(), claim.token() + 1)))
        .isEqualTo("CLAIM_STALE");
    // A claim whose lease lapsed cannot fence either; the next claim (next token) can.
    h.expireLease(intent);
    assertThat(fence(c)).isEqualTo("CLAIM_STALE");
    DispatchHarness.SqlClaim next = h.sqlClaim(intent, "worker-fence-it-next");
    assertThat(next.token()).isEqualTo(claim.token() + 1);
    assertThat(fence(c, executor, digest, next)).isEqualTo("FENCED");
    assertThat(h.actionState(c.actionId())).isEqualTo("DISPATCHING");
    assertThat(fence(c)).isEqualTo("ALREADY_DISPATCHED");
    assertThat(record(c, "executor-other-02", none)).isEqualTo("WRONG_EXECUTOR");
    // A pre-send receipt can only say FAILED_NO_EFFECT; a receipt must describe this dispatch.
    assertThatThrownBy(
            () ->
                record(
                    c,
                    DispatchHarness.EXECUTOR.value(),
                    "UNKNOWN",
                    "EXECUTOR_PRE_SEND_CHECK",
                    receipt(c, ExecutionOutcome.UNKNOWN, ReceiptSource.PROVIDER_RESPONSE)))
        .isInstanceOf(SQLException.class);
    assertThatThrownBy(
            () ->
                record(
                    c,
                    DispatchHarness.EXECUTOR.value(),
                    "SUCCEEDED",
                    "PROVIDER_RESPONSE",
                    receipt(c, ExecutionOutcome.UNKNOWN, ReceiptSource.PROVIDER_RESPONSE)))
        .isInstanceOf(SQLException.class);
    assertThat(h.actionState(c.actionId())).isEqualTo("DISPATCHING");
    assertThat(record(c, DispatchHarness.EXECUTOR.value(), none)).isEqualTo("RECORDED");
    assertThat(h.actionState(c.actionId())).isEqualTo("FAILED_NO_EFFECT");
    assertThat(
            record(
                c,
                DispatchHarness.EXECUTOR.value(),
                receipt(
                    c, ExecutionOutcome.FAILED_NO_EFFECT, ReceiptSource.EXECUTOR_PRE_SEND_CHECK)))
        .isEqualTo("ALREADY_RECORDED");
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.outcome_receipts where intent_id = ?",
                c.order().intent().id().value()))
        .isEqualTo(1);
    assertThat(
            h.world.query(
                "select actor, reason_code from fuzegate.action_state_history"
                    + " where action_id = ? and actor = 'EXECUTOR' order by seq",
                c.actionId()))
        .extracting(r -> r.get("reason_code"))
        .containsExactly("DISPATCH_FENCED", "PRE_SEND_REFUSAL");
  }
}
