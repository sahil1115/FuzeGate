package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.model.DecisionId;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.approval.GrantIssuer;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.domain.resolution.Resolution;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.e2e.DispatchHarness.Pending;
import dev.fuzegate.e2e.DispatchHarness.Ready;
import dev.fuzegate.e2e.RefundWorker.Prepared;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import java.net.http.HttpResponse;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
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
 * Checkpoint C2: what changes while an approval is pending (or approved but not yet committed) does
 * to it, end to end. Humans approve over HTTP through the real control service and the local
 * development IdP; the real resolver, Cedar decision point, ledger, atomic commit and executor run
 * against real PostgreSQL and the synthetic provider. For every change the result is a denial at a
 * named layer or a documented winning transition, and the provider never holds an effect made with
 * the changed action's committed key. The broker's own step-9 re-verification (Phase 10) is shown
 * with the production grant verifier against the envelope rebuilt from fresh trusted state; the
 * stand-in broker then deliberately skips it, so the later layers are what is tested.
 */
@Tag("AT-APPR-02")
@Tag("FS-09")
@Tag("TINV-11")
class PendingApprovalChangesIT {

  private static final String CUSTOMER = DispatchHarness.CUSTOMER;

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

  // ------------------------------------------------------------------------------ helpers

  private SignedGrant signed(String approvalId) throws SQLException {
    Map<String, Object> row =
        h.world
            .query(
                "select canonical_body, signing_key_id, signature from fuzegate.approval_grants"
                    + " where approval_id = ?",
                approvalId)
            .get(0);
    return new SignedGrant(
        Contracts.parseTrusted(
            (byte[]) row.get("canonical_body"), ApprovalGrant.SCHEMA, ApprovalGrant::fromFields),
        (String) row.get("signing_key_id"),
        (String) row.get("signature"));
  }

  private ResolvedRefund fresh(TaskContract task, Pending p) {
    Resolution<ResolvedRefund> r =
        h.worker.resolver.resolve(
            task,
            Environment.SANDBOX,
            RefundWorker.refund(p.order(), p.arguments().amount().minorUnits()),
            List.of());
    assertThat(r).isInstanceOf(Resolution.Resolved.class);
    return ((Resolution.Resolved<ResolvedRefund>) r).value();
  }

  /** The approval envelope the broker rebuilds at step 9 from current trusted state. */
  private static ApprovalEnvelope rebuilt(
      Pending p, ResolvedRefund fresh, PolicyRef policy, long risk) {
    ResolvedAction action = p.prepared().action();
    return new ApprovalEnvelope(
        action.actionId(),
        action.actionDigest(),
        action.identity(),
        action.task(),
        new MutableStateBinding(fresh.resourceVersions(), policy, risk, 0, 2),
        new EffectCeiling(
            action.effect().maxAmount(),
            action.effect().maxRecords(),
            action.effect().maxRecipients()),
        DispatchHarness.EXECUTOR,
        p.envelope().tier());
  }

  /** Step 9: the fields in which the grant no longer binds current state (empty: it binds). */
  private List<String> stepNine(Pending p, ApprovalEnvelope current) throws SQLException {
    GrantVerifier.Result result =
        new GrantVerifier(h.trust, Duration.ofSeconds(5))
            .verify(signed(p.approvalId()), current, DispatchHarness.EXECUTOR, Instant.now());
    return result.valid() ? List.of() : result.changedFields();
  }

  private static DispatchRefusal refusal(DispatchResult result) {
    assertThat(result).as(String.valueOf(result)).isInstanceOf(DispatchResult.Refused.class);
    return ((DispatchResult.Refused) result).reason();
  }

  /** No provider refund made with this action's key, no fence, no dispatch record. */
  private void assertNoEffect(Prepared prepared, String order) throws SQLException {
    assertThat(h.refunds(order))
        .as("provider refunds with the action's key")
        .noneMatch(r -> prepared.downstream().equals(r.get("idempotency_key")));
    assertThat(h.evidenceTypes(prepared.actionId())).doesNotContain("DISPATCH_FENCED");
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.executor_dispatches where action_id = ?",
                prepared.actionId()))
        .isZero();
  }

  /** A committed intent's evidence carries exactly the intent's task binding. */
  private void assertCommittedBinding(Ready r) throws SQLException {
    var task = r.order().intent().envelope().task();
    String action = r.prepared().actionId();
    assertThat(h.evidenceField(action, "INTENT_COMMITTED", "task_id"))
        .isEqualTo(task.taskId().value());
    assertThat(h.evidenceField(action, "INTENT_COMMITTED", "contract_digest"))
        .isEqualTo(task.contractDigest().value());
    assertThat(h.evidenceField(action, "INTENT_COMMITTED", "contract_version"))
        .isEqualTo(String.valueOf(task.contractVersion()));
    assertThat(h.evidenceField(action, "INTENT_COMMITTED", "execution_envelope_digest"))
        .isEqualTo(r.order().intent().envelope().digest().value());
  }

  private Map<String, Object> snapshot(Pending p) throws SQLException {
    Map<String, Object> s = new LinkedHashMap<>();
    s.put("approval_status", h.approvalStatus(p.approvalId()));
    Optional<Map<String, Object>> grant = h.grantOf(p.approvalId());
    s.put(
        "grant",
        grant
            .map(
                g ->
                    Map.of(
                        "revoked",
                        g.get("revoked_at") != null,
                        "consumed_by_attempt",
                        String.valueOf(g.get("consumed_by_attempt_id"))))
            .orElse(Map.of()));
    s.put("action_state", h.actionState(p.actionId()));
    s.put("reservation_state", h.world.reservationState(p.actionId()));
    s.put("outbox_entries", h.outboxCount(p.actionId()));
    s.put(
        "provider_refunds_with_action_key",
        h.refunds(p.order()).stream()
            .filter(r -> p.prepared().downstream().equals(r.get("idempotency_key")))
            .count());
    s.put("provider_refunds_on_order", h.refunds(p.order()).size());
    s.put("evidence", h.evidenceTypes(p.actionId()));
    return s;
  }

  private Decision later(Ready r, DecisionOutcome outcome, long risk, List<String> reasons) {
    return later(r, outcome, risk, reasons, r.decision().obligations());
  }

  /** A newer decision for the same action (a re-evaluation), with the given obligations. */
  private Decision later(
      Ready r,
      DecisionOutcome outcome,
      long risk,
      List<String> reasons,
      List<dev.fuzegate.contracts.action.Obligation> obligations) {
    Decision d = r.decision();
    return new Decision(
        new DecisionId("dec-" + UUID.randomUUID()),
        d.actionId(),
        d.actionDigest(),
        d.tenant(),
        d.task(),
        d.lifecycleGeneration(),
        outcome,
        reasons,
        outcome == DecisionOutcome.REQUIRE_APPROVAL ? obligations : List.of(),
        d.policy(),
        risk,
        d.evaluatedAt().plusMillis(5).truncatedTo(ChronoUnit.MILLIS));
  }

  // ------------------------------------------------------------------------------ scenarios

  /**
   * AT-APPR-02, ADV-05, FS-09: the provider's order changes while the approval is pending (another
   * refund moves its version) or its refund recipient is replaced (a provider-side instrument
   * change, TEST-ONLY). The human still sees and approves the preview bound at opening; the grant
   * no longer binds the rebuilt envelope ({@code state.resource_versions}); an intent a stand-in
   * broker commits anyway is refused by the executor's re-resolution; the provider holds no refund
   * made with the action's key.
   */
  @Test
  @Tag("ADV-05")
  void providerChangesWhilePendingVoidTheGrantAndNeverReachTheProvider() throws Exception {
    h = new DispatchHarness("c2_pending_provider", true);
    control = new ControlPlane(h);
    List<String> orders = h.world.orders(2, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);
    Map<String, Object> evidence = new LinkedHashMap<>();

    // Version: another refund on the order while the approval is pending.
    Pending version = h.pending(task, orders.get(0), 3_000);
    RefundWorker.Attempt other =
        h.worker.attempt(
            task, DispatchHarness.RUN, orders.get(0), 1_000, "idem-" + UUID.randomUUID());
    assertThat(other.stage()).isEqualTo(RefundWorker.Stage.SUCCEEDED);
    assertThat(control.approve(version).statusCode()).isEqualTo(200);
    PolicyRef policy = version.decision().policy().orElseThrow();
    assertThat(stepNine(version, rebuilt(version, fresh(task, version), policy, 0)))
        .containsExactly("state.resource_versions");
    Ready versionReady = h.ready(version);
    assertThat(h.commit(versionReady)).isEqualTo(new IntentCommitter.Committed(false));
    assertCommittedBinding(versionReady);
    assertThat(refusal(h.dispatcher().dispatch(versionReady.order())))
        .isEqualTo(DispatchRefusal.TARGET_VERSION_STALE);
    assertNoEffect(version.prepared(), version.order());
    assertThat(h.refunds(orders.get(0))).hasSize(1); // only the other refund
    evidence.put("resource_version", snapshot(version));

    // Recipient: the provider replaces the order's refund instrument (its version moves with it).
    Pending recipient = h.pending(task, orders.get(1), 3_000);
    String before = recipient.prepared().resolved().snapshot().recipient().value();
    try (Connection provider =
        DriverManager.getConnection(
            h.world.p.db.jdbcUrl(PostgresFixture.PROVIDER_DATABASE),
            PostgresFixture.PROVIDER_ROLE,
            h.world.p.db.providerPassword())) {
      B2World.exec(provider, "alter table provider.orders disable trigger orders_versioned");
      try {
        B2World.exec(
            provider,
            "update provider.orders set payment_instrument = ?, version = version + 1"
                + " where order_id = ?",
            "pi-card-c2-replaced",
            orders.get(1));
      } finally {
        B2World.exec(provider, "alter table provider.orders enable trigger orders_versioned");
      }
    }
    assertThat(control.approve(recipient).statusCode()).isEqualTo(200);
    ResolvedRefund replaced = fresh(task, recipient);
    assertThat(replaced.snapshot().recipient().value())
        .isNotEqualTo(before)
        .isEqualTo("pi-card-c2-replaced");
    assertThat(stepNine(recipient, rebuilt(recipient, replaced, policy, 0)))
        .containsExactly("state.resource_versions");
    Ready recipientReady = h.ready(recipient);
    assertThat(h.commit(recipientReady)).isEqualTo(new IntentCommitter.Committed(false));
    assertThat(refusal(h.dispatcher().dispatch(recipientReady.order())))
        .isIn(DispatchRefusal.TARGET_VERSION_STALE, DispatchRefusal.SCOPE_CHANGED);
    assertNoEffect(recipient.prepared(), recipient.order());
    assertThat(h.refunds(orders.get(1))).isEmpty();
    evidence.put("recipient", snapshot(recipient));
    h.assertChainValid(task);
    h.world.evidence("pending-provider-changes", evidence);
  }

  /**
   * AT-APPR-02, ADV-05, FS-09: a changed amount is a different action, and the approval of the
   * first can never authorize it (GRANT_MISMATCH at the commit, refused by the executor when staged
   * by the owner); the approved amount is the one the provider refunds. A newer trusted risk
   * revision recorded after approval (a re-evaluation) voids the grant at step 9 and at the
   * executor. A newer policy revision activated while pending makes the commit refuse POLICY_STALE.
   */
  @Test
  @Tag("ADV-05")
  @Tag("ADV-06")
  void amountRiskAndPolicyChangesNeverYieldAnUnapprovedEffect() throws Exception {
    h = new DispatchHarness("c2_pending_state", true);
    control = new ControlPlane(h);
    List<String> orders = h.world.orders(3, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);
    Map<String, Object> evidence = new LinkedHashMap<>();

    // Amount: approved at 30.00; the agent re-proposes 45.00 for the same order.
    Pending approved = h.pending(task, orders.get(0), 3_000);
    assertThat(control.approve(approved).statusCode()).isEqualTo(200);
    Prepared larger = h.worker.awaitingApproval(task, DispatchHarness.RUN, orders.get(0), 4_500, 2);
    assertThat(larger.stopped()).isEmpty();
    h.worker.move(larger.actionId(), "READY");
    assertThat(h.worker.reserve(larger)).isEmpty();
    Map<String, Object> grant = h.grantOf(approved.approvalId()).orElseThrow();
    Ready stolen =
        h.order(
            larger,
            larger.decision().orElseThrow(),
            Optional.of(new dev.fuzegate.contracts.model.GrantId((String) grant.get("grant_id"))),
            Optional.of(
                new dev.fuzegate.contracts.digest.Digest((String) grant.get("payload_digest"))),
            Optional.of(approved.envelope().digest()),
            DispatchHarness.EXECUTOR);
    assertThat(h.commit(stolen)).isEqualTo(new IntentCommitter.Refused("GRANT_MISMATCH"));
    h.insertIntent(stolen.order());
    h.worker.move(larger.actionId(), "INTENT_COMMITTED");
    assertThat(refusal(h.dispatcher().dispatch(stolen.order())))
        .isIn(DispatchRefusal.GRANT_NOT_CURRENT, DispatchRefusal.GRANT_NOT_CLAIMED_BY_ATTEMPT);
    assertNoEffect(larger, orders.get(0));
    // LUW-P2: the refused stolen-grant action still holds an unresolved reservation and therefore
    // its order and payment claims, which (correctly) keep the genuine approved request for the
    // same order from reserving. Its dispatch was refused before any fence or provider contact, so
    // no effect is established (asserted above); resolve it through the real lifecycle,
    // INTENT_COMMITTED to CANCELLED (NO_EFFECT_ESTABLISHED, RELEASE), then release its hold, which
    // releases its claims with the reservation. The same-order scenario and every assertion stay.
    String largerStateAtRefusal = h.actionState(larger.actionId());
    h.worker.move(larger.actionId(), "CANCELLED");
    assertThat(
            h.worker.ledger.release(new dev.fuzegate.contracts.model.ActionId(larger.actionId())))
        .isInstanceOf(dev.fuzegate.broker.budget.JdbcBudgetLedger.Applied.class);
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.refund_target_claims where action_id = ?"
                    + " and released_at is null",
                larger.actionId()))
        .as("the released hold's claims were released with it")
        .isZero();
    Ready genuine = h.ready(approved);
    assertThat(h.commit(genuine)).isEqualTo(new IntentCommitter.Committed(false));
    assertThat(h.dispatcher().dispatch(genuine.order()))
        .isInstanceOf(DispatchResult.Dispatched.class);
    assertThat(h.refunds(orders.get(0)))
        .singleElement()
        .satisfies(
            r ->
                assertThat(r)
                    .containsEntry("amount_minor", 3_000)
                    .containsEntry("idempotency_key", approved.prepared().downstream()));
    evidence.put("amount_approved", snapshot(approved));
    evidence.put(
        "amount_changed",
        Map.of(
            "action_state",
            largerStateAtRefusal,
            "action_state_after_no_effect_cancel",
            h.actionState(larger.actionId()),
            "provider_refunds_with_action_key",
            h.refunds(orders.get(0)).stream()
                .filter(r -> larger.downstream().equals(r.get("idempotency_key")))
                .count()));

    // Risk: approved and committed at risk revision 0; a re-evaluation then records revision 1.
    Pending risky = h.pending(task, orders.get(1), 3_000);
    assertThat(control.approve(risky).statusCode()).isEqualTo(200);
    Ready riskyReady = h.ready(risky);
    h.recordDecision(
        later(riskyReady, DecisionOutcome.REQUIRE_APPROVAL, 1, List.of("POLICY_PERMIT")));
    PolicyRef policy = risky.decision().policy().orElseThrow();
    assertThat(stepNine(risky, rebuilt(risky, fresh(task, risky), policy, 1)))
        .containsExactly("state.risk_revision");
    // Observation C2-R1, fixed in Phase 10 (V12): the atomic commit compares the latest decision's
    // whole binding, including its trusted risk revision, with the envelope, and refuses before any
    // write: no grant consumed, no intent, no outbox entry, no provider contact.
    long accesses = h.accesses(orders.get(1));
    assertThat(h.commit(riskyReady))
        .isEqualTo(new IntentCommitter.Refused("AUTHORIZATION_MISMATCH"));
    assertThat(h.outboxCount(risky.actionId())).isZero();
    assertThat(h.grantOf(risky.approvalId()).orElseThrow().get("consumed_by_attempt_id")).isNull();
    assertThat(h.accesses(orders.get(1))).isEqualTo(accesses);
    assertNoEffect(risky.prepared(), risky.order());
    evidence.put("risk_revision", snapshot(risky));

    // Policy: a newer revision is activated while the approval is pending (tenant-wide, so last).
    Pending stalePolicy = h.pending(task, orders.get(2), 3_000);
    Map<String, Object> active =
        h.world
            .query(
                "select revision, bundle_digest from fuzegate.policy_activations"
                    + " where tenant_id = ? order by revision desc limit 1",
                B2World.TENANT)
            .get(0);
    h.world.owner(
        "insert into fuzegate.policy_activations (tenant_id, environment, revision,"
            + " bundle_digest, change_class) values (?, 'SANDBOX', ?, ?, 'NARROWING')",
        B2World.TENANT,
        ((Number) active.get("revision")).longValue() + 1,
        (String) active.get("bundle_digest"));
    assertThat(control.approve(stalePolicy).statusCode()).isEqualTo(200);
    Ready stalePolicyReady = h.ready(stalePolicy);
    assertThat(h.commit(stalePolicyReady)).isEqualTo(new IntentCommitter.Refused("POLICY_STALE"));
    assertThat(h.outboxCount(stalePolicy.actionId())).isZero();
    assertThat(h.grantOf(stalePolicy.approvalId()).orElseThrow().get("consumed_by_attempt_id"))
        .isNull();
    assertNoEffect(stalePolicy.prepared(), stalePolicy.order());
    evidence.put("policy_revision", snapshot(stalePolicy));
    h.assertChainValid(task);
    h.world.evidence("pending-state-changes", evidence);
  }

  /**
   * AT-TASK-19, TASK-05, AT-TASK-25, TINV-08: task changes void pending and approved authority, and
   * a successful human approval never overrides a task denial. Narrowing while pending invalidates
   * the request (the later approval is refused, no grant); narrowing after approval revokes the
   * unclaimed grant and the commit refuses TASK_STALE, even when the order stays in the new scope
   * (the old version's approval is simply stale); a pause after approval refuses TASK_NOT_ACTIVE; a
   * denial recorded by re-evaluation after approval refuses AUTHORIZATION_DENIED at the commit and
   * at the executor. The provider holds nothing for any of them.
   */
  @Test
  @Tag("AT-TASK-19")
  @Tag("TASK-05")
  @Tag("AT-TASK-25")
  @Tag("TINV-08")
  void taskChangesVoidPendingAndApprovedAuthorityAndApprovalNeverOverridesATaskDenial()
      throws Exception {
    h = new DispatchHarness("c2_pending_task", true);
    control = new ControlPlane(h);
    List<String> orders = h.world.orders(10, 9_000, CUSTOMER);
    Map<String, Object> evidence = new LinkedHashMap<>();

    // Narrowed while pending: the order leaves the scope.
    TaskContract t1 = h.task(orders.subList(0, 2));
    Pending pendingNarrowed = h.pending(t1, orders.get(0), 2_000);
    HttpResponse<String> change =
        control.change(DispatchHarness.next(t1, List.of(orders.get(1))), "C2 narrow while pending");
    assertThat(change.statusCode()).as(change.body()).isEqualTo(200);
    assertThat(change.body()).contains("\"status\":\"PUBLISHED\"");
    assertThat(h.approvalStatus(pendingNarrowed.approvalId())).isEqualTo("INVALIDATED");
    assertThat(h.actionState(pendingNarrowed.actionId())).isEqualTo("DENIED");
    HttpResponse<String> late = control.approve(pendingNarrowed);
    assertThat(late.statusCode()).as(late.body()).isNotEqualTo(200);
    assertThat(h.grantOf(pendingNarrowed.approvalId())).isEmpty();
    // A new request for the order under the new version is refused by resolution: out of scope.
    TaskContract t1v2 = DispatchHarness.next(t1, List.of(orders.get(1)));
    Prepared outOfScope =
        h.worker.awaitingApproval(t1v2, DispatchHarness.RUN, orders.get(0), 2_000, 3);
    assertThat(outOfScope.stopped()).isPresent();
    assertThat(outOfScope.stopped().get().stage()).isEqualTo(RefundWorker.Stage.RESOLUTION_DENIED);
    assertNoEffect(pendingNarrowed.prepared(), pendingNarrowed.order());
    evidence.put("narrowed_while_pending", snapshot(pendingNarrowed));

    // Narrowed after approval (order out of scope), and after approval with the order still in
    // scope: the unclaimed grant is revoked and the commit refuses the stale version.
    for (boolean keepOrder : List.of(false, true)) {
      TaskContract t = h.task(orders.subList(keepOrder ? 4 : 2, keepOrder ? 6 : 4));
      String order = orders.get(keepOrder ? 4 : 2);
      String spare = orders.get(keepOrder ? 5 : 3);
      Pending p = h.pending(t, order, 2_000);
      assertThat(control.approve(p).statusCode()).isEqualTo(200);
      Ready r = h.ready(p);
      HttpResponse<String> narrowed =
          control.change(
              DispatchHarness.next(t, keepOrder ? List.of(order) : List.of(spare)),
              "C2 narrow after approval");
      assertThat(narrowed.statusCode()).as(narrowed.body()).isEqualTo(200);
      assertThat(narrowed.body()).contains("\"status\":\"PUBLISHED\"");
      assertThat(h.approvalStatus(p.approvalId())).isEqualTo("INVALIDATED");
      assertThat(h.grantOf(p.approvalId()).orElseThrow().get("revoked_at")).isNotNull();
      assertThat(h.commit(r)).isEqualTo(new IntentCommitter.Refused("TASK_STALE"));
      assertThat(h.claim(r, "att-9-" + p.actionId())).isIn("GRANT_REVOKED", "TASK_STALE");
      assertThat(h.outboxCount(p.actionId())).isZero();
      assertNoEffect(p.prepared(), order);
      evidence.put(
          keepOrder ? "stale_version_order_still_in_scope" : "narrowed_after_approval",
          snapshot(p));
    }

    // Paused after approval.
    TaskContract t3 = h.task(orders.subList(6, 8));
    Pending paused = h.pending(t3, orders.get(6), 2_000);
    assertThat(control.approve(paused).statusCode()).isEqualTo(200);
    Ready pausedReady = h.ready(paused);
    HttpResponse<String> pause = control.pause(t3);
    assertThat(pause.statusCode()).as(pause.body()).isEqualTo(200);
    assertThat(h.commit(pausedReady)).isEqualTo(new IntentCommitter.Refused("TASK_NOT_ACTIVE"));
    assertThat(h.grantOf(paused.approvalId()).orElseThrow().get("revoked_at")).isNotNull();
    assertNoEffect(paused.prepared(), paused.order());
    evidence.put("paused_after_approval", snapshot(paused));

    // A denial recorded by re-evaluation after approval (task scope), before and after commit.
    TaskContract t4 = h.task(orders.subList(8, 10));
    Pending denied = h.pending(t4, orders.get(8), 2_000);
    assertThat(control.approve(denied).statusCode()).isEqualTo(200);
    Ready deniedReady = h.ready(denied);
    h.recordDecision(later(deniedReady, DecisionOutcome.DENY, 0, List.of("TASK_SCOPE_VIOLATION")));
    assertThat(h.commit(deniedReady))
        .isEqualTo(new IntentCommitter.Refused("AUTHORIZATION_DENIED"));
    Pending deniedLater = h.pending(t4, orders.get(9), 2_000);
    assertThat(control.approve(deniedLater).statusCode()).isEqualTo(200);
    Ready deniedLaterReady = h.ready(deniedLater);
    assertThat(h.commit(deniedLaterReady)).isEqualTo(new IntentCommitter.Committed(false));
    h.recordDecision(
        later(deniedLaterReady, DecisionOutcome.DENY, 0, List.of("TASK_SCOPE_VIOLATION")));
    long accesses = h.accesses(orders.get(9));
    assertThat(refusal(h.dispatcher().dispatch(deniedLaterReady.order())))
        .isEqualTo(DispatchRefusal.AUTHORIZATION_DENIED);
    assertThat(h.accesses(orders.get(9))).isEqualTo(accesses);
    assertNoEffect(denied.prepared(), denied.order());
    assertNoEffect(deniedLater.prepared(), deniedLater.order());
    evidence.put("denied_after_approval", snapshot(denied));
    evidence.put("denied_after_commit", snapshot(deniedLater));

    for (TaskContract t : List.of(t1, t3, t4)) {
      h.assertChainValid(t);
    }
    assertThat(h.world.single("select count(*) from fuzegate.executor_dispatches")).isZero();
    h.world.evidence("pending-task-changes", evidence);
  }

  /**
   * FS-02: without a human decision the action holds, and the request expires into a denial; a
   * broker that proceeds without a grant anyway is refused (GRANT_MISSING) at the commit and at the
   * executor. An approval after expiry is refused and issues nothing.
   */
  @Test
  @Tag("FS-02")
  @Tag("AT-FC-01")
  void anUnavailableApprovalHoldsAndExpiresButIsNeverBypassed() throws Exception {
    h = new DispatchHarness("c2_pending_unavailable", true);
    control = new ControlPlane(h);
    List<String> orders = h.world.orders(2, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);

    // A broker that skips the approval: REQUIRE_APPROVAL recorded last, no grant in the order.
    Pending skipped = h.pending(task, orders.get(0), 2_000);
    h.worker.move(skipped.actionId(), "READY");
    assertThat(h.worker.reserve(skipped.prepared())).isEmpty();
    Ready noGrant =
        h.order(
            skipped.prepared(),
            skipped.decision(),
            Optional.empty(),
            Optional.empty(),
            Optional.empty(),
            DispatchHarness.EXECUTOR);
    h.recordDecision(
        later(
            noGrant,
            DecisionOutcome.REQUIRE_APPROVAL,
            0,
            List.of("POLICY_PERMIT"),
            skipped.decision().obligations()));
    assertThat(h.commit(noGrant)).isEqualTo(new IntentCommitter.Refused("GRANT_MISSING"));
    h.insertIntent(noGrant.order());
    h.worker.move(skipped.actionId(), "INTENT_COMMITTED");
    assertThat(refusal(h.dispatcher().dispatch(noGrant.order())))
        .isEqualTo(DispatchRefusal.GRANT_MISSING);
    assertNoEffect(skipped.prepared(), skipped.order());

    // A request nobody decides expires into a denial; a late approval issues nothing.
    ApprovalService shortLived =
        new ApprovalService(
            new Transactions(h.world.dataSource(DbRole.CONTROL)),
            new GrantIssuer(
                new GrantKeys.Signer("grant-p8-k1", h.grantKeys.getPrivate()),
                Duration.ofMinutes(5)),
            new ApprovalService.Settings(Duration.ofSeconds(2), 100, 100));
    Prepared held = h.worker.awaitingApproval(task, DispatchHarness.RUN, orders.get(1), 2_000, 2);
    String approvalId =
        shortLived
            .open(
                new ApprovalService.OpenRequest(
                    DispatchHarness.approvalEnvelope(
                        held, held.decision().orElseThrow().policy().orElseThrow(), 2),
                    held.action(),
                    held.resolved(),
                    DispatchHarness.facts(held.decision().orElseThrow(), 0),
                    Optional.empty()))
            .approvalId();
    long deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
    int expired = 0;
    while (expired == 0 && System.nanoTime() < deadline) {
      Thread.sleep(250);
      expired = shortLived.expireDue(10);
    }
    assertThat(expired).isEqualTo(1);
    assertThat(h.approvalStatus(approvalId)).isEqualTo("EXPIRED");
    assertThat(h.actionState(held.actionId())).isEqualTo("DENIED");
    Pending asPending =
        new Pending(
            held,
            held.decision().orElseThrow(),
            DispatchHarness.approvalEnvelope(
                held, held.decision().orElseThrow().policy().orElseThrow(), 2),
            approvalId);
    HttpResponse<String> late = control.approve(asPending);
    assertThat(late.statusCode()).as(late.body()).isNotEqualTo(200);
    assertThat(h.grantOf(approvalId)).isEmpty();
    assertNoEffect(held, orders.get(1));
    h.assertChainValid(task);
    h.world.evidence(
        "approval-unavailable",
        Map.of(
            "skipped_approval", snapshot(skipped),
            "expired_request_status", h.approvalStatus(approvalId),
            "expired_action_state", h.actionState(held.actionId()),
            "late_approval_http_status", late.statusCode()));
  }
}
