package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.DecisionId;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.idempotency.IdempotencyClaim;
import dev.fuzegate.domain.idempotency.IdempotencyRecord;
import dev.fuzegate.domain.idempotency.IdempotencyScope;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.domain.task.admin.TaskTemplate;
import dev.fuzegate.e2e.DispatchHarness.Pending;
import dev.fuzegate.e2e.DispatchHarness.Ready;
import dev.fuzegate.e2e.RefundWorker.Prepared;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.testing.DbRole;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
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
 * Checkpoint C2, ADV-06 and AT-TASK-24: a human-approved grant is authority for exactly one action
 * of one tenant, run, task, executor and attempt, and only within its lifetime. Replays go through
 * every consumer that could accept them (the claim-first grant claim, the atomic dispatch-ready
 * commit, the executor), each with all its other prerequisites genuinely present, so the grant
 * binding is what refuses. Expiry is tested at its exact boundary: the database's consumption check
 * against the transaction's own clock, the executor's conservative check against an injected clock.
 */
@Tag("ADV-06")
@Tag("AT-TASK-24")
@Tag("INV-06")
class GrantReplayIT {

  private static final String CUSTOMER = DispatchHarness.CUSTOMER;
  private static final TenantId GLOBEX = new TenantId("tenant-globex");
  private static final ExecutorId OTHER_EXECUTOR = new ExecutorId("executor-other-02");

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

  private static DispatchRefusal refusal(DispatchResult result) {
    assertThat(result).as(String.valueOf(result)).isInstanceOf(DispatchResult.Refused.class);
    return ((DispatchResult.Refused) result).reason();
  }

  /** A READY, reserved refund whose decision requires approval (no approval request opened). */
  private Prepared reservedAwaitingNothing(TaskContract task, String run, String order)
      throws SQLException {
    Prepared prepared = h.worker.awaitingApproval(task, run, order, 2_000, 2);
    assertThat(prepared.stopped()).isEmpty();
    h.worker.move(prepared.actionId(), "READY");
    assertThat(h.worker.reserve(prepared)).isEmpty();
    return prepared;
  }

  /** The claim function, as the broker role, for any executor. */
  private String claim(Ready donor, String payload, ExecutorId executor, String attempt)
      throws SQLException {
    try (Connection c = h.world.connect(DbRole.BROKER);
        PreparedStatement s =
            c.prepareStatement("select outcome from fuzegate.claim_approval_grant(?, ?, ?, ?)")) {
      s.setString(1, donor.grant().orElseThrow().value());
      s.setString(2, payload);
      s.setString(3, executor.value());
      s.setString(4, attempt);
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        return rows.getString(1);
      }
    }
  }

  private void globexEvent(TaskId task, String from, String to, long generation)
      throws SQLException {
    h.world.owner(
        "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
            + " contract_version, from_state, to_state, from_generation, to_generation,"
            + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
            + " values (?, ?, ?, 1, ?, ?, ?, ?, 'TRUSTED_WORKFLOW', 'wf-c2', 'C2_FIXTURE',"
            + " now() - interval '1 minute', '\\x7b7d'::bytea)",
        "evt-" + UUID.randomUUID(),
        GLOBEX.value(),
        task.value(),
        from,
        to,
        generation - 1,
        generation);
  }

  /**
   * A tenant-globex refund action with every prerequisite the commit checks before the grant (an
   * ACTIVE task at the bound version, live kill state, a REQUIRE_APPROVAL decision), staged by the
   * owning role, and an order for it that names the donor's grant.
   */
  private DispatchOrder globexOrderNaming(Ready donor) throws SQLException {
    TaskTemplate template = TaskFixture.template(GLOBEX);
    h.world.owner(
        "insert into fuzegate.task_templates (tenant_id, template_id, template_version,"
            + " template_digest, status, canonical_body, reviewed_by)"
            + " values (?, ?, ?, ?, 'REVIEWED', ?, 'user-template-reviewer')",
        GLOBEX.value(),
        template.id().value(),
        template.version(),
        template.digest().value(),
        CanonicalJson.bytes(template.toJson()));
    TaskId id = new TaskId("task-c2-globex-" + UUID.randomUUID());
    TaskContract task =
        TaskFixture.contract(
            template,
            id,
            1,
            GLOBEX,
            List.of("order-c2-globex-1"),
            TaskFixture.ceilings(40_000, 10_000, 10),
            Instant.now().minusSeconds(3_600).truncatedTo(ChronoUnit.MILLIS),
            86_400 * 2L,
            TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, "user-author-01"),
            "cust-globex");
    h.world.owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, 1, ?, ?, ?, 'SANDBOX', ?)",
        id.value(),
        GLOBEX.value(),
        task.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        CanonicalJson.bytes(task.toJson()));
    h.world.owner(
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        id.value(),
        GLOBEX.value(),
        id.value());
    globexEvent(id, null, "DRAFT", 1);
    h.world.owner(
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
            + " where task_id = ?",
        id.value());
    globexEvent(id, "DRAFT", "ACTIVE", 2);
    h.world.owner(
        "insert into fuzegate.kill_switches (tenant_id, generation, state, reason_code)"
            + " values (?, 0, 'LIVE', 'PROVISIONED')",
        GLOBEX.value());
    ResolvedAction a = donor.order().action();
    RefundCreateArguments args = (RefundCreateArguments) a.arguments();
    RequestId request = new RequestId("req-" + UUID.randomUUID());
    IdempotencyKey key = new IdempotencyKey("idem-" + UUID.randomUUID());
    Digest requestDigest =
        new ActionProposal(request, key, Optional.empty(), args, Optional.empty()).requestDigest();
    IdempotencyClaim claim =
        h.worker.store.claim(
            new IdempotencyScope(
                GLOBEX,
                SampleContracts.INITIATOR,
                SampleContracts.WORKLOAD,
                Operation.REFUND_CREATE,
                key),
            request,
            requestDigest,
            RefundWorker.RETENTION);
    IdempotencyRecord record = ((IdempotencyClaim.Created) claim).record();
    ResolvedAction globex =
        new ResolvedAction(
            record.action(),
            request,
            key,
            requestDigest,
            new ActionIdentity(
                GLOBEX,
                SampleContracts.INITIATOR,
                SampleContracts.WORKLOAD,
                new RunId("run-c2-globex"),
                Optional.empty(),
                List.of()),
            new TaskBindingRef(id, 1, task.contractDigest()),
            a.adapter(),
            args,
            a.targets(),
            a.destination(),
            a.capabilities(),
            a.dataClasses(),
            a.effect(),
            a.resolvedAt());
    h.world.owner(
        "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = 1,"
            + " contract_digest = ?, lifecycle_generation = 2 where action_id = ?",
        globex.actionDigest().value(),
        id.value(),
        task.contractDigest().value(),
        globex.actionId().value());
    Decision d = donor.decision();
    h.recordDecision(
        new Decision(
            new DecisionId("dec-" + UUID.randomUUID()),
            globex.actionId(),
            globex.actionDigest(),
            GLOBEX,
            globex.task(),
            2,
            DecisionOutcome.REQUIRE_APPROVAL,
            d.reasonCodes(),
            d.obligations(),
            d.policy(),
            0,
            Instant.now().truncatedTo(ChronoUnit.MILLIS)));
    ExecutionEnvelope e = donor.order().intent().envelope();
    ExecutionEnvelope envelope =
        new ExecutionEnvelope(
            globex.actionId(),
            globex.actionDigest(),
            GLOBEX,
            globex.task(),
            e.state(),
            e.executor(),
            e.reservation(),
            e.grant(),
            e.approvalEnvelopeDigest(),
            new IdempotencyKey(record.downstreamKey().value()),
            e.notAfter());
    ExecutionIntent intent =
        DispatchHarness.intent("att-1-" + globex.actionId().value(), envelope, 1);
    return new DispatchOrder(intent, globex);
  }

  /**
   * One grant, replayed everywhere it must not work: another run's action and another task's action
   * in the same tenant, another tenant's action (all prerequisites staged), another executor, a
   * second attempt, a mismatched payload digest. Refused at the claim, the commit and the executor;
   * the provider sees no request for any of them, and the genuine action is refunded exactly once.
   */
  @Test
  @Tag("AT-APPR-03")
  void aGrantIsAuthorityForExactlyOneTenantRunTaskExecutorAndAttempt() throws Exception {
    h = new DispatchHarness("c2_replay", true);
    control = new ControlPlane(h);
    List<String> orders = h.world.orders(3, 9_000, CUSTOMER);
    String secondRun = "run-c2-2";
    h.run(secondRun);
    TaskContract taskA = h.task(orders.subList(0, 2));
    h.bind(taskA, secondRun);
    TaskContract taskC = h.task(orders.subList(2, 3));

    Pending approved = h.pending(taskA, orders.get(0), 4_000);
    assertThat(control.approve(approved).statusCode()).isEqualTo(200);
    Ready genuine = h.ready(approved);
    String payload = genuine.grantPayload().orElseThrow().value();
    // The replays' own actions, resolved (read from the provider) and reserved before counting.
    Prepared otherRun = reservedAwaitingNothing(taskA, secondRun, orders.get(1));
    Prepared otherTask = reservedAwaitingNothing(taskC, DispatchHarness.RUN, orders.get(2));
    Map<String, String> outcomes = new LinkedHashMap<>();
    Map<String, Long> accessesBefore = new LinkedHashMap<>();
    for (String order : orders) {
      accessesBefore.put(order, h.accesses(order));
    }

    // Before the genuine commit: the claim function.
    outcomes.put(
        "claim/other-executor",
        claim(genuine, payload, OTHER_EXECUTOR, "att-x-" + approved.actionId()));
    outcomes.put(
        "claim/wrong-payload",
        claim(
            genuine,
            approved.envelope().digest().value(),
            DispatchHarness.EXECUTOR,
            "att-x-" + approved.actionId()));

    // The atomic commit, each replay with its own genuine prerequisites.
    Ready otherRunOrder =
        h.order(
            otherRun,
            otherRun.decision().orElseThrow(),
            genuine.grant(),
            genuine.grantPayload(),
            Optional.of(approved.envelope().digest()),
            DispatchHarness.EXECUTOR);
    outcomes.put("commit/other-run", String.valueOf(h.commit(otherRunOrder)));
    Ready otherTaskOrder =
        h.order(
            otherTask,
            otherTask.decision().orElseThrow(),
            genuine.grant(),
            genuine.grantPayload(),
            Optional.of(approved.envelope().digest()),
            DispatchHarness.EXECUTOR);
    outcomes.put("commit/other-task", String.valueOf(h.commit(otherTaskOrder)));
    DispatchOrder globex = globexOrderNaming(genuine);
    outcomes.put(
        "commit/other-tenant",
        String.valueOf(
            new IntentCommitter(h.world.dataSource(DbRole.BROKER))
                .commit(globex, genuine.grantPayload())));
    Ready otherExecutor =
        h.order(
            approved.prepared(),
            approved.decision(),
            genuine.grant(),
            genuine.grantPayload(),
            Optional.of(approved.envelope().digest()),
            OTHER_EXECUTOR);
    outcomes.put("commit/other-executor", String.valueOf(h.commit(otherExecutor)));
    // The genuine attempt commits; a second attempt of the same action then cannot.
    assertThat(h.commit(genuine)).isEqualTo(new IntentCommitter.Committed(false));
    ExecutionIntent second =
        DispatchHarness.intent(
            "att-2-" + approved.actionId(), genuine.order().intent().envelope(), 2);
    outcomes.put(
        "commit/second-attempt",
        String.valueOf(
            new IntentCommitter(h.world.dataSource(DbRole.BROKER))
                .commit(
                    new DispatchOrder(second, genuine.order().action()), genuine.grantPayload())));
    outcomes.put(
        "claim/second-attempt",
        claim(genuine, payload, DispatchHarness.EXECUTOR, "att-2-" + approved.actionId()));

    // The executor: crafted intents staged by the owning role, and the genuine one to the wrong
    // executor.
    h.insertIntent(otherRunOrder.order());
    h.worker.move(otherRun.actionId(), "INTENT_COMMITTED");
    outcomes.put(
        "executor/other-run", refusal(h.dispatcher().dispatch(otherRunOrder.order())).name());
    h.insertIntent(otherTaskOrder.order());
    h.worker.move(otherTask.actionId(), "INTENT_COMMITTED");
    outcomes.put(
        "executor/other-task", refusal(h.dispatcher().dispatch(otherTaskOrder.order())).name());
    outcomes.put(
        "executor/other-executor",
        refusal(
                h.dispatcher(
                        OTHER_EXECUTOR,
                        h.world.p.provider.baseUrl(),
                        h.credentials(h.credentialFile),
                        null,
                        Clock.systemUTC())
                    .dispatch(genuine.order()))
            .name());

    assertThat(outcomes)
        .containsEntry("claim/other-executor", "WRONG_EXECUTOR")
        .containsEntry("claim/wrong-payload", "GRANT_MISMATCH")
        .containsEntry(
            "commit/other-run", String.valueOf(new IntentCommitter.Refused("GRANT_MISMATCH")))
        .containsEntry(
            "commit/other-task", String.valueOf(new IntentCommitter.Refused("GRANT_MISMATCH")))
        .containsEntry(
            "commit/other-tenant", String.valueOf(new IntentCommitter.Refused("GRANT_MISMATCH")))
        .containsEntry(
            "commit/other-executor", String.valueOf(new IntentCommitter.Refused("GRANT_MISMATCH")))
        .containsEntry(
            "commit/second-attempt", String.valueOf(new IntentCommitter.Refused("GRANT_CONSUMED")))
        .containsEntry("claim/second-attempt", "GRANT_CONSUMED")
        .containsEntry("executor/other-executor", "WRONG_EXECUTOR");
    assertThat(outcomes.get("executor/other-run"))
        .isIn("GRANT_NOT_CURRENT", "GRANT_NOT_CLAIMED_BY_ATTEMPT");
    assertThat(outcomes.get("executor/other-task"))
        .isIn("GRANT_NOT_CURRENT", "GRANT_NOT_CLAIMED_BY_ATTEMPT");
    // None of the replays reached the provider: no request of any kind for any order.
    for (String order : orders) {
      assertThat(h.accesses(order)).as(order).isEqualTo(accessesBefore.get(order));
      assertThat(h.refunds(order)).as(order).isEmpty();
    }
    // Only the genuine attempt holds the grant, in one attempt row.
    assertThat(h.grantOf(approved.approvalId()).orElseThrow())
        .containsEntry("consumed_by_attempt_id", genuine.order().intent().id().value());
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.execution_attempts where grant_id = ?",
                genuine.grant().orElseThrow().value()))
        .isEqualTo(1);

    // The genuine action is refunded once; replays afterwards change nothing.
    DispatchResult done = h.dispatcher().dispatch(genuine.order());
    assertThat(done).isInstanceOf(DispatchResult.Dispatched.class);
    assertThat(((DispatchResult.Dispatched) done).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(refusal(h.dispatcher().dispatch(otherRunOrder.order())))
        .isIn(DispatchRefusal.GRANT_NOT_CURRENT, DispatchRefusal.GRANT_NOT_CLAIMED_BY_ATTEMPT);
    assertThat(h.refunds(orders.get(0))).hasSize(1);
    assertThat(h.refunds(orders.get(1))).isEmpty();
    assertThat(h.refunds(orders.get(2))).isEmpty();
    h.assertChainValid(taskA);
    h.assertChainValid(taskC);
    Map<String, Object> evidence = new LinkedHashMap<>(outcomes);
    evidence.put("genuine_action", approved.actionId());
    evidence.put("genuine_grant", genuine.grant().orElseThrow().value());
    evidence.put(
        "provider_refunds",
        Map.of(
            "order_a",
            h.refunds(orders.get(0)).size(),
            "order_other_run",
            h.refunds(orders.get(1)).size(),
            "order_other_task",
            h.refunds(orders.get(2)).size()));
    h.world.evidence("grant-replay", evidence);
  }

  /** TEST-ONLY time passes: moves one grant's stored expiry (triggers off for one statement). */
  private void setExpiry(Ready r, OffsetDateTime at) throws SQLException {
    try (Connection owner = h.world.connect(DbRole.MIGRATOR)) {
      B2World.exec(owner, "alter table fuzegate.approval_grants disable trigger user");
      try {
        B2World.exec(
            owner,
            "update fuzegate.approval_grants set expires_at = ? where grant_id = ?",
            at,
            r.grant().orElseThrow().value());
      } finally {
        B2World.exec(owner, "alter table fuzegate.approval_grants enable trigger user");
      }
    }
  }

  private static OffsetDateTime transactionNow(Connection c) throws SQLException {
    try (PreparedStatement s = c.prepareStatement("select now()");
        ResultSet rows = s.executeQuery()) {
      rows.next();
      return rows.getObject(1, OffsetDateTime.class);
    }
  }

  private String claimIn(Connection c, Ready r, String attempt) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement("select outcome from fuzegate.claim_approval_grant(?, ?, ?, ?)")) {
      s.setString(1, r.grant().orElseThrow().value());
      s.setString(2, r.grantPayload().orElseThrow().value());
      s.setString(3, DispatchHarness.EXECUTOR.value());
      s.setString(4, attempt);
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        return rows.getString(1);
      }
    }
  }

  /**
   * FS-11, ADV-06 (expiry): an unconsumed grant is consumable strictly before its expiry and not at
   * it, by the commit and by the claim-first claim, each measured against its own transaction's
   * clock (microsecond resolution). Once consumed, its database expiry no longer matters, but the
   * executor still treats the signed grant as expired {@code skew} before its stated expiry: one
   * millisecond earlier it dispatches. The execution envelope's own expiry has the same
   * conservative boundary.
   */
  @Test
  @Tag("FS-11")
  void expiryIsExactAtConsumptionAndConservativeAtTheExecutor() throws Exception {
    h = new DispatchHarness("c2_expiry", true);
    List<String> orders = h.world.orders(4, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);
    Map<String, Object> evidence = new LinkedHashMap<>();

    // The commit: expires_at = now() refuses; now() + 1 microsecond commits.
    Ready atCommit = h.ready(task, orders.get(0), 2_000, true);
    try (Connection b = h.world.connect(DbRole.BROKER)) {
      b.setAutoCommit(false);
      OffsetDateTime now = transactionNow(b);
      setExpiry(atCommit, now);
      assertThat(h.commitIn(b, atCommit)).isEqualTo("GRANT_EXPIRED");
      b.rollback();
      now = transactionNow(b);
      setExpiry(atCommit, now.plusNanos(1_000));
      assertThat(h.commitIn(b, atCommit)).isEqualTo("COMMITTED");
      b.commit();
      evidence.put(
          "commit_boundary", Map.of("at_now", "GRANT_EXPIRED", "now_plus_1us", "COMMITTED"));
    }

    // The claim-first claim: the same boundary; then the commit of the claiming attempt, after the
    // stored expiry has passed, still lands (consumption happened in time).
    Ready atClaim = h.ready(task, orders.get(1), 2_000, true);
    String attempt = atClaim.order().intent().id().value();
    try (Connection b = h.world.connect(DbRole.BROKER)) {
      b.setAutoCommit(false);
      OffsetDateTime now = transactionNow(b);
      setExpiry(atClaim, now);
      assertThat(claimIn(b, atClaim, attempt)).isEqualTo("GRANT_EXPIRED");
      b.rollback();
      now = transactionNow(b);
      setExpiry(atClaim, now.plusNanos(1_000));
      assertThat(claimIn(b, atClaim, attempt)).isEqualTo("CLAIMED");
      b.commit();
    }
    assertThat(h.commit(atClaim)).isEqualTo(new IntentCommitter.Committed(false));
    evidence.put("claim_boundary", Map.of("at_now", "GRANT_EXPIRED", "now_plus_1us", "CLAIMED"));

    // The executor: the signed grant's lifetime minus the verifier's skew (5 s here).
    ApprovalGrant signedA = DispatchHarness.grantPayload(h.world, atCommit.grant().orElseThrow());
    Instant boundary = signedA.expiresAt().minusSeconds(5);
    DispatchResult atBoundary =
        h.dispatcher(
                DispatchHarness.EXECUTOR,
                h.world.p.provider.baseUrl(),
                h.credentials(h.credentialFile),
                null,
                Clock.fixed(boundary, ZoneOffset.UTC))
            .dispatch(atCommit.order());
    assertThat(refusal(atBoundary)).isEqualTo(DispatchRefusal.GRANT_INVALID);
    assertThat(((DispatchResult.Refused) atBoundary).detail()).contains("EXPIRED");
    assertThat(h.refunds(orders.get(0))).isEmpty();
    DispatchResult justBefore =
        h.dispatcher(
                DispatchHarness.EXECUTOR,
                h.world.p.provider.baseUrl(),
                h.credentials(h.credentialFile),
                null,
                Clock.fixed(boundary.minusMillis(1), ZoneOffset.UTC))
            .dispatch(atCommit.order());
    assertThat(justBefore).isInstanceOf(DispatchResult.Dispatched.class);
    assertThat(h.refunds(orders.get(0))).hasSize(1);
    evidence.put(
        "executor_grant_boundary",
        Map.of(
            "grant_expires_at", signedA.expiresAt().toString(),
            "at_expiry_minus_skew", String.valueOf(atBoundary),
            "one_ms_earlier", String.valueOf(justBefore)));

    // The execution envelope's own expiry (no grant involved): the same conservative boundary.
    Ready allowed = h.ready(task, orders.get(2), 2_000, false);
    assertThat(h.commit(allowed)).isEqualTo(new IntentCommitter.Committed(false));
    Instant notAfter = allowed.order().intent().envelope().notAfter().minusSeconds(5);
    assertThat(
            refusal(
                h.dispatcher(
                        DispatchHarness.EXECUTOR,
                        h.world.p.provider.baseUrl(),
                        h.credentials(h.credentialFile),
                        null,
                        Clock.fixed(notAfter, ZoneOffset.UTC))
                    .dispatch(allowed.order())))
        .isEqualTo(DispatchRefusal.ENVELOPE_EXPIRED);
    assertThat(
            h.dispatcher(
                    DispatchHarness.EXECUTOR,
                    h.world.p.provider.baseUrl(),
                    h.credentials(h.credentialFile),
                    null,
                    Clock.fixed(notAfter.minusMillis(1), ZoneOffset.UTC))
                .dispatch(allowed.order()))
        .isInstanceOf(DispatchResult.Dispatched.class);
    assertThat(h.refunds(orders.get(2))).hasSize(1);

    // The claimed-in-time grant dispatches at real time.
    assertThat(h.dispatcher().dispatch(atClaim.order()))
        .isInstanceOf(DispatchResult.Dispatched.class);
    assertThat(h.refunds(orders.get(1))).hasSize(1);
    h.assertChainValid(task);
    h.world.evidence("expiry-boundaries", evidence);
  }
}
