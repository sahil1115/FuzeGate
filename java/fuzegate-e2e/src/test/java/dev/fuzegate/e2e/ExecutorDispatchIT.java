package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResolvedDestination;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.IntentId;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ReceiptSource;
import dev.fuzegate.contracts.model.ReservationId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.e2e.DispatchHarness.Committed;
import dev.fuzegate.executor.dispatch.DispatchGateway;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResponses;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import dev.fuzegate.executor.kill.KillLiveness;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.TrustRoot;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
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
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/**
 * Phase 8 at component level: the production {@link RefundDispatcher} with its own database role,
 * credential provider, kill liveness and constrained transport, against real PostgreSQL, real Cedar
 * processes, the Phase 7 approval service and the real synthetic payments provider (or a
 * fault-injecting proxy in front of it). The durable prerequisites the broker's later transaction
 * will write (decision, grant claim, intent) are test-created with the owning and broker roles.
 * Every forbidden case is refused before the provider is asked for anything, and every effect is
 * checked against the provider's own records. No route of any running service dispatches: the
 * platform guard stays closed there.
 */
@Tag("AT-MED-01")
@Tag("INV-02")
@Tag("TINV-12")
class ExecutorDispatchIT {

  private static final String CUSTOMER = DispatchHarness.CUSTOMER;

  private final List<AutoCloseable> closing = new ArrayList<>();

  @AfterEach
  void close() throws Exception {
    for (AutoCloseable c : closing) {
      c.close();
    }
  }

  private DispatchHarness harness(String name) throws SQLException, IOException {
    return harness(name, true);
  }

  private DispatchHarness harness(String name, boolean killSwitch)
      throws SQLException, IOException {
    DispatchHarness h = new DispatchHarness(name, killSwitch);
    closing.add(h);
    return h;
  }

  private static DispatchRefusal refusal(DispatchResult result) {
    assertThat(result).isInstanceOf(DispatchResult.Refused.class);
    return ((DispatchResult.Refused) result).reason();
  }

  private static DispatchResult.Dispatched dispatched(DispatchResult result) {
    assertThat(result).as(String.valueOf(result)).isInstanceOf(DispatchResult.Dispatched.class);
    return (DispatchResult.Dispatched) result;
  }

  private static DispatchOrder withEnvelope(
      DispatchOrder order, UnaryOperator<ExecutionEnvelope> change) {
    ExecutionEnvelope e = change.apply(order.intent().envelope());
    return new DispatchOrder(
        new ExecutionIntent(
            order.intent().id(),
            e,
            e.digest(),
            order.intent().attemptNumber(),
            order.intent().committedAt()),
        order.action());
  }

  private static ExecutionEnvelope envelope(
      ExecutionEnvelope e,
      ResolvedAction action,
      TenantId tenant,
      ReservationId reservation,
      Instant notAfter) {
    return new ExecutionEnvelope(
        action.actionId(),
        action.actionDigest(),
        tenant,
        action.task(),
        e.state(),
        e.executor(),
        reservation,
        e.grant(),
        e.approvalEnvelopeDigest(),
        e.providerIdempotencyKey(),
        notAfter);
  }

  private static ResolvedAction action(
      ResolvedAction a,
      TenantId tenant,
      RefundCreateArguments arguments,
      Optional<ResolvedDestination> destination) {
    return action(a, tenant, arguments, destination, a.effect());
  }

  private static ResolvedAction action(
      ResolvedAction a,
      TenantId tenant,
      RefundCreateArguments arguments,
      Optional<ResolvedDestination> destination,
      dev.fuzegate.contracts.action.EffectEstimate effect) {
    return new ResolvedAction(
        a.actionId(),
        a.requestId(),
        a.idempotencyKey(),
        a.requestDigest(),
        new dev.fuzegate.contracts.action.ActionIdentity(
            tenant,
            a.identity().initiatingPrincipal(),
            a.identity().workload(),
            a.identity().run(),
            a.identity().parentAction(),
            a.identity().delegationChain()),
        a.task(),
        a.adapter(),
        arguments,
        a.targets(),
        destination,
        a.capabilities(),
        a.dataClasses(),
        effect,
        a.resolvedAt());
  }

  // ------------------------------------------------------------------------------ scenarios

  /**
   * AT-MED-01 (positive), INV-06, TINV-11: an approved refund with every durable prerequisite is
   * dispatched once, with the committed downstream key and the bound order version, and its outcome
   * is recorded with a sanitized receipt. Re-delivering the same order (a crash-retry of the same
   * attempt, whose grant claim is REUSED) is not fresh authority: nothing is sent again. The
   * no-approval path (an ALLOW decision) dispatches without any grant.
   */
  @Test
  @Tag("INV-06")
  @Tag("TINV-11")
  @Tag("AT-APPR-04")
  void anApprovedRefundIsDispatchedOnceWithTheCommittedKey() throws Exception {
    DispatchHarness h = harness("p8_happy");
    List<String> orders = h.world.orders(2, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);
    Committed approved = h.committed(task, orders.get(0), 4_000, true);
    RefundDispatcher executor = h.dispatcher();

    DispatchResult.Dispatched result = dispatched(executor.dispatch(approved.order()));
    assertThat(result.recorded()).isTrue();
    assertThat(result.receipt().outcome()).isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(result.receipt().source()).isEqualTo(ReceiptSource.PROVIDER_RESPONSE);
    assertThat(result.receipt().providerCorrelation()).isPresent();
    List<Map<String, Object>> refunds = h.refunds(approved.orderId());
    assertThat(refunds).hasSize(1);
    assertThat(refunds.get(0))
        .containsEntry("amount_minor", 4_000)
        .containsEntry("idempotency_key", approved.prepared().downstream())
        .containsEntry("refund_id", result.receipt().providerCorrelation().get().value());
    assertThat(h.actionState(approved.actionId())).isEqualTo("SUCCEEDED");
    Map<String, Object> dispatch =
        h.world
            .query(
                "select executor_id, outcome, receipt_id from fuzegate.executor_dispatches"
                    + " where action_id = ?",
                approved.actionId())
            .get(0);
    assertThat(dispatch)
        .containsEntry("executor_id", DispatchHarness.EXECUTOR.value())
        .containsEntry("outcome", "SUCCEEDED")
        .containsEntry("receipt_id", result.receipt().id().value());
    assertThat(
            h.world.query(
                "select actor, reason_code from fuzegate.action_state_history"
                    + " where action_id = ? and actor = 'EXECUTOR' order by seq",
                approved.actionId()))
        .extracting(r -> r.get("reason_code"))
        .containsExactly("DISPATCH_FENCED", "PROVIDER_OUTCOME");
    // Settlement is the broker's (Phase 10): the reservation is still held, never released early.
    assertThat(h.world.reservationState(approved.actionId())).isEqualTo("HELD");

    // Crash-retry of the same attempt: the claim is REUSED, and it authorizes nothing new.
    Map<String, Object> grant =
        h.world
            .query(
                "select grant_id, payload_digest from fuzegate.approval_grants where grant_id = ?",
                approved.grant().orElseThrow().value())
            .get(0);
    assertThat(
            h.claim(
                (String) grant.get("grant_id"),
                (String) grant.get("payload_digest"),
                approved.order().intent().id().value()))
        .isEqualTo("REUSED");
    assertThat(refusal(executor.dispatch(approved.order())))
        .isEqualTo(DispatchRefusal.ALREADY_DISPATCHED);
    assertThat(refusal(h.dispatcher().dispatch(approved.order())))
        .isEqualTo(DispatchRefusal.ALREADY_DISPATCHED);
    assertThat(h.refunds(approved.orderId())).hasSize(1);

    // The no-approval path: an ALLOW decision and no grant.
    Committed allowed = h.committed(task, orders.get(1), 3_000, false);
    assertThat(allowed.grant()).isEmpty();
    assertThat(dispatched(executor.dispatch(allowed.order())).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(h.refunds(allowed.orderId())).hasSize(1);
    h.world.evidence(
        "dispatch-once",
        Map.of(
            "action_id", approved.actionId(),
            "downstream_key_matches_provider", true,
            "provider_refunds_after_redelivery", h.refunds(approved.orderId()).size(),
            "receipt_outcome", result.receipt().outcome().name()));
  }

  /**
   * AT-MED-01, AT-TASK-23, ADV-06: tampered, expired, wrong-executor, cross-tenant, substituted-
   * destination and prerequisite-free orders are all refused before the provider is contacted: the
   * provider's own access log for the order does not move, no refund exists, and the genuine order
   * still dispatches afterwards.
   */
  @Test
  @Tag("AT-TASK-23")
  @Tag("ADV-06")
  @Tag("AT-NET-02")
  void forbiddenOrdersNeverReachTheProvider() throws Exception {
    DispatchHarness h = harness("p8_forbidden");
    List<String> orders = h.world.orders(2, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);
    Committed c = h.committed(task, orders.get(0), 4_000, true);
    long before = h.accesses(c.orderId());
    RefundDispatcher executor = h.dispatcher();
    DispatchOrder genuine = c.order();
    ResolvedAction action = genuine.action();
    RefundCreateArguments arguments = (RefundCreateArguments) action.arguments();

    Map<String, DispatchRefusal> outcomes = new LinkedHashMap<>();
    outcomes.put(
        "tampered-not-after",
        refusal(
            executor.dispatch(
                withEnvelope(
                    genuine,
                    e ->
                        envelope(
                            e,
                            action,
                            e.tenant(),
                            e.reservation(),
                            e.notAfter().plusSeconds(60))))));
    outcomes.put(
        "tampered-reservation",
        refusal(
            executor.dispatch(
                withEnvelope(
                    genuine,
                    e ->
                        envelope(
                            e,
                            action,
                            e.tenant(),
                            new ReservationId("rsv-forged"),
                            e.notAfter())))));
    // A larger amount: a different action digest, so neither the durable action nor the intent.
    ResolvedAction larger =
        action(
            action,
            action.identity().tenant(),
            new RefundCreateArguments(
                arguments.orderId(), new Money(8_000, "USD"), arguments.reason()),
            action.destination(),
            new dev.fuzegate.contracts.action.EffectEstimate(
                Optional.of(new Money(8_000, "USD")),
                action.effect().maxRecords(),
                action.effect().maxRecipients(),
                action.effect().maxBytes(),
                action.effect().reversibility(),
                action.effect().durableSideEffects()));
    outcomes.put(
        "tampered-amount",
        refusal(
            executor.dispatch(
                withEnvelope(
                    new DispatchOrder(
                        new ExecutionIntent(
                            genuine.intent().id(),
                            envelope(
                                genuine.intent().envelope(),
                                larger,
                                genuine.intent().envelope().tenant(),
                                genuine.intent().envelope().reservation(),
                                genuine.intent().envelope().notAfter()),
                            envelope(
                                    genuine.intent().envelope(),
                                    larger,
                                    genuine.intent().envelope().tenant(),
                                    genuine.intent().envelope().reservation(),
                                    genuine.intent().envelope().notAfter())
                                .digest(),
                            1,
                            genuine.intent().committedAt()),
                        larger),
                    e -> e))));
    TenantId globex = new TenantId("tenant-globex");
    ResolvedAction otherTenant = action(action, globex, arguments, action.destination());
    outcomes.put(
        "cross-tenant",
        refusal(
            executor.dispatch(
                withEnvelope(
                    new DispatchOrder(
                        new ExecutionIntent(
                            genuine.intent().id(),
                            envelope(
                                genuine.intent().envelope(),
                                otherTenant,
                                globex,
                                genuine.intent().envelope().reservation(),
                                genuine.intent().envelope().notAfter()),
                            envelope(
                                    genuine.intent().envelope(),
                                    otherTenant,
                                    globex,
                                    genuine.intent().envelope().reservation(),
                                    genuine.intent().envelope().notAfter())
                                .digest(),
                            1,
                            genuine.intent().committedAt()),
                        otherTenant),
                    e -> e))));
    ResolvedAction substituted =
        action(
            action,
            action.identity().tenant(),
            arguments,
            Optional.of(
                new ResolvedDestination(
                    new DestinationId("dest-attacker-payments"),
                    DestinationClass.PAYMENT_PROVIDER)));
    outcomes.put(
        "substituted-destination",
        refusal(
            executor.dispatch(
                new DispatchOrder(
                    new ExecutionIntent(
                        genuine.intent().id(),
                        envelope(
                            genuine.intent().envelope(),
                            substituted,
                            genuine.intent().envelope().tenant(),
                            genuine.intent().envelope().reservation(),
                            genuine.intent().envelope().notAfter()),
                        envelope(
                                genuine.intent().envelope(),
                                substituted,
                                genuine.intent().envelope().tenant(),
                                genuine.intent().envelope().reservation(),
                                genuine.intent().envelope().notAfter())
                            .digest(),
                        1,
                        genuine.intent().committedAt()),
                    substituted))));
    outcomes.put(
        "wrong-executor",
        refusal(
            h.dispatcher(
                    new ExecutorId("executor-other-02"),
                    h.world.p.provider.baseUrl(),
                    h.credentials(h.credentialFile),
                    null,
                    Clock.systemUTC())
                .dispatch(genuine)));
    outcomes.put(
        "expired",
        refusal(
            h.dispatcher(
                    DispatchHarness.EXECUTOR,
                    h.world.p.provider.baseUrl(),
                    h.credentials(h.credentialFile),
                    null,
                    Clock.offset(Clock.systemUTC(), Duration.ofMinutes(10)))
                .dispatch(genuine)));
    outcomes.put(
        "unknown-intent",
        refusal(
            executor.dispatch(
                new DispatchOrder(
                    new ExecutionIntent(
                        new IntentId("att-1-unknown-" + UUID.randomUUID()),
                        genuine.intent().envelope(),
                        genuine.intent().envelope().digest(),
                        1,
                        genuine.intent().committedAt()),
                    action))));
    // The intent of another action, presented with this action's envelope.
    Committed other = h.committed(task, orders.get(1), 2_000, true);
    outcomes.put(
        "intent-for-another-action",
        refusal(
            executor.dispatch(
                new DispatchOrder(
                    new ExecutionIntent(
                        other.order().intent().id(),
                        genuine.intent().envelope(),
                        genuine.intent().envelope().digest(),
                        1,
                        genuine.intent().committedAt()),
                    action))));

    assertThat(outcomes)
        .containsEntry("tampered-not-after", DispatchRefusal.ENVELOPE_MISMATCH)
        .containsEntry("tampered-reservation", DispatchRefusal.ENVELOPE_MISMATCH)
        .containsEntry("tampered-amount", DispatchRefusal.ENVELOPE_MISMATCH)
        .containsEntry("cross-tenant", DispatchRefusal.ENVELOPE_MISMATCH)
        .containsEntry("substituted-destination", DispatchRefusal.DESTINATION_MISMATCH)
        .containsEntry("wrong-executor", DispatchRefusal.WRONG_EXECUTOR)
        .containsEntry("expired", DispatchRefusal.ENVELOPE_EXPIRED)
        .containsEntry("unknown-intent", DispatchRefusal.PREREQUISITE_MISSING)
        .containsEntry("intent-for-another-action", DispatchRefusal.ENVELOPE_MISMATCH);
    assertThat(h.accesses(c.orderId())).as("provider accesses for the order").isEqualTo(before);
    assertThat(h.refunds(c.orderId())).isEmpty();
    assertThat(h.actionState(c.actionId())).isEqualTo("INTENT_COMMITTED");

    // The genuine order was not consumed by any of the refusals.
    assertThat(dispatched(executor.dispatch(genuine)).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(h.refunds(c.orderId())).hasSize(1);
    h.world.evidence("forbidden-orders", Map.of("refusals", outcomes.toString()));
  }

  /**
   * AT-TASK-26, TASK-05, GNG-07, TINV-12: after the grant was claimed and the intent committed, a
   * pause, an amendment, a revoked assignment, a newer policy or a moved kill generation each stop
   * the dispatch with zero provider access; a moved provider version stops it at re-resolution with
   * no new refund. A still-valid signature from before the change never suffices.
   */
  @Test
  @Tag("AT-TASK-26")
  @Tag("TASK-05")
  @Tag("GNG-07")
  @Tag("FS-T1")
  void changesAfterTheClaimStopTheDispatch() throws Exception {
    DispatchHarness h = harness("p8_changes");
    List<String> orders = h.world.orders(7, 9_000, CUSTOMER);
    RefundDispatcher executor = h.dispatcher();
    Map<String, DispatchRefusal> outcomes = new LinkedHashMap<>();

    // Pause.
    TaskContract paused = h.task(List.of(orders.get(0)));
    Committed c1 = h.committed(paused, orders.get(0), 4_000, true);
    h.world.owner(
        "update fuzegate.tasks set lifecycle_state = 'PAUSED', lifecycle_generation = 3"
            + " where task_id = ?",
        paused.taskId().value());
    outcomes.put("paused", refusal(executor.dispatch(c1.order())));

    // Amendment: version 2 at generation 3.
    TaskContract amended = h.task(List.of(orders.get(1)));
    Committed c2 = h.committed(amended, orders.get(1), 4_000, true);
    TaskContract v2 =
        dev.fuzegate.domain.task.admin.TaskFixture.contract(
            dev.fuzegate.domain.task.admin.TaskFixture.template(new TenantId(B2World.TENANT)),
            amended.taskId(),
            2,
            new TenantId(B2World.TENANT),
            List.of(orders.get(1)),
            dev.fuzegate.domain.task.admin.TaskFixture.ceilings(40_000, 10_000, 10),
            amended.validity().notBefore(),
            86_400 * 2L,
            dev.fuzegate.contracts.model.TaskActor.of(
                dev.fuzegate.contracts.model.TaskActorType.AUTHORIZED_HUMAN, "user-author-01"),
            CUSTOMER);
    h.world.owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, 2, ?, ?, ?, 'SANDBOX', ?)",
        v2.taskId().value(),
        B2World.TENANT,
        v2.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        CanonicalJson.bytes(v2.toJson()));
    h.world.owner(
        "update fuzegate.tasks set current_contract_version = 2, lifecycle_generation = 3"
            + " where task_id = ?",
        amended.taskId().value());
    outcomes.put("amended", refusal(executor.dispatch(c2.order())));

    // The workload's assignment to the task is revoked.
    TaskContract unbound = h.task(List.of(orders.get(2)));
    Committed c3 = h.committed(unbound, orders.get(2), 4_000, true);
    h.world.owner(
        "update fuzegate.task_bindings set revoked_at = now() where task_id = ?",
        unbound.taskId().value());
    outcomes.put("assignment-revoked", refusal(executor.dispatch(c3.order())));

    // The provider's order changes (a refund made outside FuzeGate) after the claim: the bound
    // version is stale at re-resolution, so the provider is read but nothing is refunded. A second
    // refund through FuzeGate cannot be the cause: the order is claimed (V26).
    TaskContract moving = h.task(List.of(orders.get(3)));
    Committed c4 = h.committed(moving, orders.get(3), 4_000, true);
    RefundWorker.Attempt otherRefund =
        h.worker.attempt(
            moving, DispatchHarness.RUN, orders.get(3), 1_000, "idem-" + UUID.randomUUID());
    assertThat(otherRefund.stage()).isEqualTo(RefundWorker.Stage.BUDGET_DENIED);
    try (Connection c =
        DriverManager.getConnection(
            h.world.p.db.jdbcUrl(PostgresFixture.PROVIDER_DATABASE),
            PostgresFixture.PROVIDER_ROLE,
            h.world.p.db.providerPassword())) {
      B2World.exec(
          c,
          "update provider.orders set refunded_minor = refunded_minor + 1000 where order_id = ?",
          orders.get(3));
    }
    outcomes.put("target-version-moved", refusal(executor.dispatch(c4.order())));
    assertThat(h.refunds(c4.orderId())).isEmpty();

    // A newer policy revision is activated after the decision.
    TaskContract policy = h.task(List.of(orders.get(4)));
    Committed c5 = h.committed(policy, orders.get(4), 4_000, true);
    Map<String, Object> active =
        h.world
            .query(
                "select revision, bundle_digest from fuzegate.policy_activations"
                    + " where tenant_id = ? order by revision desc limit 1",
                B2World.TENANT)
            .get(0);

    // Kill: the generation moves (re-issue), then the tenant is halted.
    TaskContract killed = h.task(List.of(orders.get(5)));
    Committed c6 = h.committed(killed, orders.get(5), 4_000, true);

    long accessesBeforeKill = h.accesses(c6.orderId());
    h.world.owner(
        "update fuzegate.kill_switches set generation = 1, reason_code = 'REISSUED'"
            + " where tenant_id = ?",
        B2World.TENANT);
    outcomes.put("kill-generation-moved", refusal(executor.dispatch(c6.order())));
    h.world.owner(
        "update fuzegate.kill_switches set generation = 2, state = 'HALTED',"
            + " reason_code = 'OPERATOR_HALT' where tenant_id = ?",
        B2World.TENANT);
    outcomes.put("halted", refusal(executor.dispatch(c6.order())));
    // Kill state that cannot be established denies (mandatory liveness).
    outcomes.put(
        "kill-unavailable",
        refusal(
            h.dispatcher(
                    DispatchHarness.EXECUTOR,
                    h.world.p.provider.baseUrl(),
                    h.credentials(h.credentialFile),
                    tenant -> new KillLiveness.Unavailable("KILL_STATE_UNREADABLE"),
                    Clock.systemUTC())
                .dispatch(c6.order())));
    // Tenant-wide changes are checked in order: a newer policy is refused by the durable checks,
    // before the kill state is even consulted, so it runs last.
    h.world.owner(
        "insert into fuzegate.policy_activations (tenant_id, environment, revision, bundle_digest,"
            + " change_class) values (?, 'SANDBOX', ?, ?, 'NARROWING')",
        B2World.TENANT,
        ((Number) active.get("revision")).longValue() + 1,
        (String) active.get("bundle_digest"));
    outcomes.put("policy-newer", refusal(executor.dispatch(c5.order())));

    assertThat(outcomes)
        .containsEntry("paused", DispatchRefusal.TASK_NOT_ACTIVE)
        .containsEntry("amended", DispatchRefusal.TASK_STALE)
        .containsEntry("assignment-revoked", DispatchRefusal.ASSIGNMENT_REVOKED)
        .containsEntry("target-version-moved", DispatchRefusal.TARGET_VERSION_STALE)
        .containsEntry("policy-newer", DispatchRefusal.POLICY_STALE)
        .containsEntry("kill-generation-moved", DispatchRefusal.KILL_GENERATION_STALE)
        .containsEntry("halted", DispatchRefusal.KILLED)
        .containsEntry("kill-unavailable", DispatchRefusal.KILL_STATE_UNAVAILABLE);
    for (Committed c : List.of(c1, c2, c3, c5, c6)) {
      assertThat(h.refunds(c.orderId())).as(c.orderId()).isEmpty();
      assertThat(h.actionState(c.actionId())).isEqualTo("INTENT_COMMITTED");
    }
    assertThat(h.accesses(c6.orderId())).isEqualTo(accessesBeforeKill);
    assertThat(h.world.single("select count(*) from fuzegate.executor_dispatches")).isZero();

    // A tenant with no kill-switch row at all: the database liveness is unavailable, deny.
    DispatchHarness noKill = harness("p8_nokill", false);
    List<String> more = noKill.world.orders(1, 9_000, CUSTOMER);
    // The atomic commit itself refuses without kill state (Phase 9); the intent is staged by the
    // owning role so that the executor's own mandatory check is what is exercised.
    Committed c7 = noKill.staged(noKill.task(more), more.get(0), 4_000, true);
    long accesses = noKill.accesses(c7.orderId());
    assertThat(refusal(noKill.dispatcher().dispatch(c7.order())))
        .isEqualTo(DispatchRefusal.KILL_STATE_UNAVAILABLE);
    assertThat(noKill.accesses(c7.orderId())).isEqualTo(accesses);
    h.world.evidence("changes-after-claim", Map.of("refusals", outcomes.toString()));
  }

  /**
   * AT-TASK-24, ADV-06, AT-APPR-04: a grant claimed by one attempt of one action is never authority
   * for another attempt, another action or another task in the same tenant.
   */
  @Test
  @Tag("AT-TASK-24")
  @Tag("ADV-06")
  @Tag("AT-APPR-04")
  void aGrantIsNeverReusedForAnotherAttemptActionOrTask() throws Exception {
    DispatchHarness h = harness("p8_replay");
    List<String> orders = h.world.orders(2, 9_000, CUSTOMER);
    TaskContract taskA = h.task(List.of(orders.get(0)));
    TaskContract taskB = h.task(List.of(orders.get(1)));
    Committed a = h.committed(taskA, orders.get(0), 4_000, true);
    Committed b = h.committed(taskB, orders.get(1), 3_000, true);
    RefundDispatcher executor = h.dispatcher();

    // Attempt 2 of action A naming A's grant (consumed by attempt 1). Phase 9: the atomic commit
    // refuses it, and a copy crafted by the owning role gets no outbox entry (one per action), so
    // the executor refuses it before reading any record. The executor's own attempt check
    // (GRANT_NOT_CLAIMED_BY_ATTEMPT) stays covered by ExecutionChecksTest.
    ExecutionIntent second =
        DispatchHarness.intent("att-2-" + a.actionId(), a.order().intent().envelope(), 2);
    DispatchOrder secondOrder = new DispatchOrder(second, a.order().action());
    assertThat(
            new IntentCommitter(h.world.dataSource(DbRole.BROKER))
                .commit(secondOrder, a.ready().grantPayload()))
        .isEqualTo(new IntentCommitter.Refused("GRANT_CONSUMED"));
    h.insertIntent(secondOrder);
    assertThat(refusal(executor.dispatch(secondOrder)))
        .isEqualTo(DispatchRefusal.PREREQUISITE_MISSING);

    // Action B (task B, same tenant) with a second intent naming A's grant.
    ExecutionEnvelope stolen =
        new ExecutionEnvelope(
            b.order().intent().envelope().actionId(),
            b.order().intent().envelope().actionDigest(),
            b.order().intent().envelope().tenant(),
            b.order().intent().envelope().task(),
            b.order().intent().envelope().state(),
            b.order().intent().envelope().executor(),
            b.order().intent().envelope().reservation(),
            a.grant(),
            a.order().intent().envelope().approvalEnvelopeDigest(),
            b.order().intent().envelope().providerIdempotencyKey(),
            b.order().intent().envelope().notAfter());
    ExecutionIntent crossTask = DispatchHarness.intent("att-2-" + b.actionId(), stolen, 2);
    DispatchOrder crossOrder = new DispatchOrder(crossTask, b.order().action());
    assertThat(
            new IntentCommitter(h.world.dataSource(DbRole.BROKER))
                .commit(crossOrder, a.ready().grantPayload()))
        .isEqualTo(new IntentCommitter.Refused("GRANT_MISMATCH"));
    h.insertIntent(crossOrder);
    assertThat(refusal(executor.dispatch(crossOrder)))
        .isEqualTo(DispatchRefusal.PREREQUISITE_MISSING);
    // The claim function refuses A's grant for B's attempt as well.
    Map<String, Object> grantA =
        h.world
            .query(
                "select payload_digest from fuzegate.approval_grants where grant_id = ?",
                a.grant().orElseThrow().value())
            .get(0);
    assertThat(
            h.claim(
                a.grant().orElseThrow().value(),
                (String) grantA.get("payload_digest"),
                "att-3-" + b.actionId()))
        .isEqualTo("GRANT_CONSUMED");
    assertThat(h.refunds(a.orderId())).isEmpty();
    assertThat(h.refunds(b.orderId())).isEmpty();

    // The genuine attempts each dispatch once.
    assertThat(dispatched(executor.dispatch(a.order())).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(dispatched(executor.dispatch(b.order())).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(refusal(executor.dispatch(secondOrder)))
        .isEqualTo(DispatchRefusal.PREREQUISITE_MISSING);
    assertThat(h.refunds(a.orderId())).hasSize(1);
    assertThat(h.refunds(b.orderId())).hasSize(1);
  }

  /** Two executor workers racing on one committed intent: the fence admits exactly one. */
  @Test
  @Tag("ADV-06")
  void twoExecutorWorkersRacingOneIntentMakeOneRefund() throws Exception {
    DispatchHarness h = harness("p8_race");
    List<String> orders = h.world.orders(3, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);
    ExecutorService pool = Executors.newFixedThreadPool(2);
    try {
      for (String order : orders) {
        Committed c = h.committed(task, order, 2_000, true);
        RefundDispatcher first = h.dispatcher();
        RefundDispatcher second = h.dispatcher();
        CountDownLatch go = new CountDownLatch(1);
        Future<DispatchResult> r1 =
            pool.submit(
                () -> {
                  go.await();
                  return first.dispatch(c.order());
                });
        Future<DispatchResult> r2 =
            pool.submit(
                () -> {
                  go.await();
                  return second.dispatch(c.order());
                });
        go.countDown();
        List<DispatchResult> results = List.of(r1.get(), r2.get());
        assertThat(results.stream().filter(DispatchResult.Dispatched.class::isInstance)).hasSize(1);
        // The loser finds the winner's live claim (Phase 9) or, if the winner already finished,
        // the dispatch done.
        assertThat(
                results.stream()
                    .filter(DispatchResult.Refused.class::isInstance)
                    .map(r -> ((DispatchResult.Refused) r).reason()))
            .singleElement()
            .isIn(DispatchRefusal.CLAIM_HELD, DispatchRefusal.ALREADY_DISPATCHED);
        assertThat(h.refunds(order)).hasSize(1);
      }
    } finally {
      pool.shutdownNow();
    }
  }

  /**
   * ADV-03, AT-NET-02, FS-05: provider faults are classified conservatively and recorded without a
   * second effect; an unregistered address, a missing credential and a rejected credential stop the
   * dispatch before any refund.
   */
  @Test
  @Tag("ADV-03")
  @Tag("AT-NET-02")
  @Tag("FS-05")
  void providerFaultsAndCredentialFailuresNeverMakeAnUnseenOrSecondEffect() throws Exception {
    DispatchHarness h = harness("p8_faults");
    List<String> orders = h.world.orders(6, 9_000, CUSTOMER);
    TaskContract task = h.task(orders);

    record Fault(ProviderProxy.Mode mode, int refunds) {}
    List<Fault> faults =
        List.of(
            new Fault(ProviderProxy.Mode.DROP_RESPONSE, 1),
            new Fault(ProviderProxy.Mode.DROP_REQUEST, 0),
            new Fault(ProviderProxy.Mode.REDIRECT, 0));
    for (int i = 0; i < faults.size(); i++) {
      Fault fault = faults.get(i);
      Committed c = h.committed(task, orders.get(i), 2_000, true);
      ProviderProxy proxy = new ProviderProxy(h.world.p.provider.baseUrl());
      closing.add(proxy);
      proxy.writes = fault.mode();
      DispatchResult.Dispatched result =
          dispatched(
              h.dispatcher(
                      DispatchHarness.EXECUTOR,
                      proxy.baseUrl(),
                      h.credentials(h.credentialFile),
                      null,
                      Clock.systemUTC())
                  .dispatch(c.order()));
      assertThat(result.receipt().outcome())
          .as(fault.mode().name())
          .isEqualTo(ExecutionOutcome.UNKNOWN);
      assertThat(result.recorded()).isTrue();
      assertThat(h.actionState(c.actionId())).isEqualTo("UNKNOWN");
      assertThat(h.refunds(c.orderId())).as(fault.mode().name()).hasSize(fault.refunds());
      assertThat(proxy.seen().stream().filter(s -> !s.startsWith("PASS GET"))).hasSize(1);
      // A redelivery never sends again: reconciliation is by key (Phase 10).
      assertThat(refusal(h.dispatcher().dispatch(c.order())))
          .isEqualTo(DispatchRefusal.ALREADY_DISPATCHED);
      assertThat(h.refunds(c.orderId())).hasSize(fault.refunds());
    }

    // The provider resolves into a range the destination did not register: not contacted.
    Committed unregistered = h.committed(task, orders.get(3), 2_000, true);
    long before = h.accesses(unregistered.orderId());
    assertThat(
            refusal(
                h.dispatcher(
                        DispatchHarness.EXECUTOR,
                        h.world.p.provider.baseUrl(),
                        "10.96.0.0/16",
                        h.credentials(h.credentialFile),
                        null,
                        Clock.systemUTC())
                    .dispatch(unregistered.order())))
        .isEqualTo(DispatchRefusal.RESOLUTION_UNAVAILABLE);
    assertThat(h.accesses(unregistered.orderId())).isEqualTo(before);

    // The credential source is gone: refused before any provider contact, no fallback.
    Committed noCredential = h.committed(task, orders.get(4), 2_000, true);
    before = h.accesses(noCredential.orderId());
    assertThat(
            refusal(
                h.dispatcher(
                        DispatchHarness.EXECUTOR,
                        h.world.p.provider.baseUrl(),
                        h.credentials(
                            h.credentialFile.resolveSibling("missing-" + UUID.randomUUID())),
                        null,
                        Clock.systemUTC())
                    .dispatch(noCredential.order())))
        .isEqualTo(DispatchRefusal.CREDENTIAL_UNAVAILABLE);
    assertThat(h.accesses(noCredential.orderId())).isEqualTo(before);

    // A credential the provider rejects: re-resolution fails, nothing is refunded.
    Committed rejected = h.committed(task, orders.get(5), 2_000, true);
    Path wrong = Files.createTempFile("fuzegate-p8-wrong", ".key");
    Files.writeString(wrong, "fgtest-WRONGKEY-" + UUID.randomUUID().toString().replace("-", ""));
    assertThat(
            refusal(
                h.dispatcher(
                        DispatchHarness.EXECUTOR,
                        h.world.p.provider.baseUrl(),
                        h.credentials(wrong),
                        null,
                        Clock.systemUTC())
                    .dispatch(rejected.order())))
        .isEqualTo(DispatchRefusal.RESOLUTION_UNAVAILABLE);
    Files.delete(wrong);
    for (Committed c : List.of(unregistered, noCredential, rejected)) {
      assertThat(h.refunds(c.orderId())).isEmpty();
      assertThat(h.actionState(c.actionId())).isEqualTo("INTENT_COMMITTED");
    }
  }

  /**
   * AT-CRED-03, INV-02: the provider credential (and a wrong one) never appears in any log event,
   * exception trace, dispatch answer or durable record, across successes, provider faults,
   * credential failures and refusals.
   */
  @Test
  @Tag("AT-CRED-03")
  @Tag("AT-CRED-02")
  void theCredentialNeverAppearsInLogsAnswersOrRecords() throws Exception {
    Logger root = (Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
    ListAppender<ILoggingEvent> events = new ListAppender<>();
    events.start();
    root.addAppender(events);
    try {
      DispatchHarness h = harness("p8_redaction");
      List<String> orders = h.world.orders(4, 9_000, CUSTOMER);
      TaskContract task = h.task(orders);
      String key = h.world.p.executorProviderKey;
      String wrongKey = "fgtest-WRONGKEY-" + UUID.randomUUID().toString().replace("-", "");
      Path wrong = Files.createTempFile("fuzegate-p8-wrong", ".key");
      Files.writeString(wrong, wrongKey);
      List<byte[]> answers = new ArrayList<>();

      Committed ok = h.committed(task, orders.get(0), 2_000, true);
      answers.add(DispatchResponses.body(h.dispatcher().dispatch(ok.order())));
      answers.add(DispatchResponses.body(h.dispatcher().dispatch(ok.order())));
      Committed dropped = h.committed(task, orders.get(1), 2_000, true);
      ProviderProxy proxy = new ProviderProxy(h.world.p.provider.baseUrl());
      closing.add(proxy);
      proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
      answers.add(
          DispatchResponses.body(
              h.dispatcher(
                      DispatchHarness.EXECUTOR,
                      proxy.baseUrl(),
                      h.credentials(h.credentialFile),
                      null,
                      Clock.systemUTC())
                  .dispatch(dropped.order())));
      Committed wrongCredential = h.committed(task, orders.get(2), 2_000, true);
      answers.add(
          DispatchResponses.body(
              h.dispatcher(
                      DispatchHarness.EXECUTOR,
                      h.world.p.provider.baseUrl(),
                      h.credentials(wrong),
                      null,
                      Clock.systemUTC())
                  .dispatch(wrongCredential.order())));
      Committed tampered = h.committed(task, orders.get(3), 2_000, true);
      answers.add(
          DispatchResponses.body(
              h.dispatcher()
                  .dispatch(
                      withEnvelope(
                          tampered.order(),
                          e ->
                              envelope(
                                  e,
                                  tampered.order().action(),
                                  e.tenant(),
                                  e.reservation(),
                                  e.notAfter().plusSeconds(1))))));
      Files.delete(wrong);

      List<String> texts = new ArrayList<>();
      for (ILoggingEvent event : events.list) {
        texts.add(event.getFormattedMessage());
        if (event.getThrowableProxy() != null) {
          texts.add(ThrowableProxyUtil.asString(event.getThrowableProxy()));
        }
      }
      answers.forEach(a -> texts.add(new String(a, StandardCharsets.UTF_8)));
      for (Map<String, Object> row :
          h.world.query(
              "select convert_from(canonical_body, 'UTF8') as body from fuzegate.outcome_receipts")) {
        texts.add((String) row.get("body"));
      }
      for (Map<String, Object> row : h.world.query("select * from fuzegate.executor_dispatches")) {
        texts.add(row.toString());
      }
      for (Map<String, Object> row : h.world.query("select * from fuzegate.action_state_history")) {
        texts.add(row.toString());
      }
      assertThat(texts).isNotEmpty();
      assertThat(String.join("\n", texts)).doesNotContain(key).doesNotContain(wrongKey);
      assertThat(h.dispatcher().toString()).doesNotContain(key);
      h.world.evidence(
          "credential-redaction",
          Map.of("log_events_scanned", events.list.size(), "answers_scanned", answers.size()));
    } finally {
      root.detachAppender(events);
    }
  }

  /**
   * AT-MED-01, AT-ID-02: only a broker service token for the executor audience, bound to these
   * exact bytes and never used before, reaches the dispatcher; the order is strictly parsed, so an
   * extra URL, header or credential member is refused; and the platform guard closes everything.
   */
  @Test
  @Tag("AT-ID-02")
  @Tag("ADV-01")
  void onlyABrokerServiceTokenBoundToTheExactOrderReachesTheDispatcher() throws Exception {
    DispatchHarness h = harness("p8_gateway");
    List<String> orders = h.world.orders(1, 9_000, CUSTOMER);
    Committed c = h.committed(h.task(orders), orders.get(0), 2_000, true);
    long before = h.accesses(c.orderId());
    String issuerName = "https://broker.p8.test";
    ECKey brokerKey = SigningKeys.generate("svc-p8-1");
    TokenIssuer broker = new TokenIssuer(brokerKey, issuerName);
    TokenIssuer rogue = new TokenIssuer(SigningKeys.generate("svc-p8-rogue"), issuerName);
    Path trust = Files.createTempFile("fuzegate-p8-service", ".jwks.json");
    Files.writeString(trust, SigningKeys.publicJwkSet(brokerKey));
    TokenVerifier verifier =
        new TokenVerifier(
            TokenProfile.executorService(issuerName), TrustRoot.load(trust), ServiceTokens.CLAIMS);
    RefundDispatcher dispatcher = h.dispatcher();
    DispatchGateway gateway =
        DispatchGateway.of(
            verifier,
            new ReplayGuard(1_000, TokenProfile.DEFAULT_CLOCK_SKEW),
            dispatcher,
            () -> true,
            Clock.systemUTC());
    DispatchGateway closed =
        DispatchGateway.of(
            verifier,
            new ReplayGuard(1_000, TokenProfile.DEFAULT_CLOCK_SKEW),
            dispatcher,
            () -> false,
            Clock.systemUTC());
    byte[] body = CanonicalJson.bytes(c.order().toJson());
    Instant now = Instant.now();

    assertThat(refusal(closed.handle(ServiceTokens.issue(broker, body, now), body)))
        .isEqualTo(DispatchRefusal.DISPATCH_DISABLED);
    assertThat(refusal(gateway.handle(null, body))).isEqualTo(DispatchRefusal.UNAUTHENTICATED);
    assertThat(refusal(gateway.handle(ServiceTokens.issue(rogue, body, now), body)))
        .isEqualTo(DispatchRefusal.UNAUTHENTICATED);
    byte[] other = CanonicalJson.bytes(c.order().action().toJson());
    assertThat(refusal(gateway.handle(ServiceTokens.issue(broker, other, now), body)))
        .isEqualTo(DispatchRefusal.UNAUTHENTICATED);
    // A workload token for the broker audience is not a service token.
    String workloadToken = h.world.p.token(dev.fuzegate.devtools.DevFixtures.RUN_A);
    assertThat(refusal(gateway.handle(workloadToken, body)))
        .isEqualTo(DispatchRefusal.UNAUTHENTICATED);
    // Extra members (a URL, a header, a credential) are not part of the order: strictly refused.
    String json = new String(body, StandardCharsets.UTF_8);
    for (String extra :
        List.of(
            "\"url\":\"http://169.254.169.254/\",",
            "\"headers\":{\"Authorization\":\"Bearer x\"},",
            "\"credential\":\"k\",")) {
      byte[] smuggled = ("{" + extra + json.substring(1)).getBytes(StandardCharsets.UTF_8);
      assertThat(refusal(gateway.handle(ServiceTokens.issue(broker, smuggled, now), smuggled)))
          .as(extra)
          .isEqualTo(DispatchRefusal.MALFORMED_ORDER);
    }
    assertThat(h.accesses(c.orderId())).isEqualTo(before);

    String token = ServiceTokens.issue(broker, body, now);
    assertThat(dispatched(gateway.handle(token, body)).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    // The same token again is a replay.
    assertThat(refusal(gateway.handle(token, body))).isEqualTo(DispatchRefusal.UNAUTHENTICATED);
    assertThat(h.refunds(c.orderId())).hasSize(1);
    Files.delete(trust);
  }
}
