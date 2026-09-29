package dev.fuzegate.e2e;

import dev.fuzegate.adapters.payments.RefundAdapter;
import dev.fuzegate.adapters.payments.RefundTargetResolver;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.broker.idempotency.JdbcIdempotencyStore;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.idempotency.IdempotencyClaim;
import dev.fuzegate.domain.idempotency.IdempotencyRecord;
import dev.fuzegate.domain.idempotency.IdempotencyRetention;
import dev.fuzegate.domain.idempotency.IdempotencyScope;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.domain.resolution.Resolution;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;
import dev.fuzegate.domain.task.TaskReferenceResolver.TaskSnapshot;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.decision.Authority;
import dev.fuzegate.policy.decision.PolicyDecision;
import dev.fuzegate.policy.decision.PolicyDecisionPoint;
import dev.fuzegate.policy.decision.PolicyRequest;
import dev.fuzegate.policy.decision.Target;
import dev.fuzegate.policy.decision.TaskState;
import java.security.SecureRandom;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;
import javax.sql.DataSource;

/**
 * TEST-ONLY competing worker for Checkpoint B2: one broker/executor stand-in with its own
 * connection pool, idempotency store, budget ledger, constrained transport and refund adapter, and
 * a policy decision point backed by the real Cedar evaluator. It runs the full component flow for
 * one refund:
 *
 * <ol>
 *   <li>trusted target resolution against the synthetic provider (task scope, ownership, payment);
 *   <li>idempotency claim of the caller key for the canonical request (PROPOSED action, stored
 *       downstream key);
 *   <li>policy decision (company Cedar policy, task, principal, workload, risk);
 *   <li>atomic budget reservation (every dimension, the side-effect ledger);
 *   <li>execution intent, dispatch through the adapter, and settlement, release or UNKNOWN hold.
 * </ol>
 *
 * The owning database role stands in for the transitions of later phases (approval Phase 7, the
 * executor Phase 8, the transaction Phase 10): it binds the action, moves it through its states and
 * writes intents and reconciliation receipts, exactly as {@code JdbcBudgetLedgerIT} does. No route
 * of any running service is involved: sensitive public dispatch stays disabled.
 */
final class RefundWorker {

  static final RegisteredDestination PAYMENTS =
      new RegisteredDestination(
          new DestinationId("dest-synthetic-payments"),
          DestinationClass.PAYMENT_PROVIDER,
          Environment.SANDBOX);
  static final IdempotencyRetention RETENTION = new IdempotencyRetention(Duration.ofDays(7));
  static final Authority FULL_AUTHORITY =
      new Authority(
          true,
          EnumSet.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE),
          EnumSet.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE),
          0);

  /** Where one attempt stopped. */
  enum Stage {
    RESOLUTION_DENIED,
    IDEMPOTENCY_CONFLICT,
    IDEMPOTENT_REPLAY,
    POLICY_DENIED,
    BUDGET_DENIED,
    ALREADY_RESERVED,
    SEND_REFUSED,
    SUCCEEDED,
    NO_EFFECT,
    UNKNOWN
  }

  /**
   * One attempt, as evidence.
   *
   * @param worker worker name
   * @param callerKey caller idempotency key
   * @param order order
   * @param minor amount
   * @param stage where it stopped
   * @param detail stable reason
   * @param actionId action (empty before the claim)
   * @param downstreamKey stored downstream key (empty before the claim)
   * @param startedNanos start (System.nanoTime)
   * @param finishedNanos end
   */
  record Attempt(
      String worker,
      String callerKey,
      String order,
      long minor,
      Stage stage,
      String detail,
      Optional<String> actionId,
      Optional<String> downstreamKey,
      long startedNanos,
      long finishedNanos) {

    Map<String, Object> evidence() {
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("worker", worker);
      m.put("caller_key", callerKey);
      m.put("order", order);
      m.put("amount_minor", minor);
      m.put("stage", stage.name());
      m.put("detail", detail);
      m.put("action_id", actionId.orElse(null));
      m.put("started_ns", startedNanos);
      m.put("finished_ns", finishedNanos);
      return m;
    }
  }

  final String name;
  final B2World world;
  final DataSource broker;
  final JdbcIdempotencyStore store;
  final JdbcBudgetLedger ledger;
  final ConstrainedTransport transport;
  final RefundAdapter adapter;
  final RefundTargetResolver resolver;
  final PolicyDecisionPoint decisions;

  RefundWorker(String name, B2World world, DataSource broker, PolicyDecisionPoint decisions) {
    this(name, world, broker, broker, decisions, world.p.provider.baseUrl(), HostResolver.SYSTEM);
  }

  /**
   * A worker whose ledger uses {@code ledgerData} (a fault-injecting source) and whose transport
   * targets {@code baseUrl} (a fixture in front of the provider) through {@code resolver}.
   */
  RefundWorker(
      String name,
      B2World world,
      DataSource broker,
      DataSource ledgerData,
      PolicyDecisionPoint decisions,
      String baseUrl,
      HostResolver resolver) {
    this.name = name;
    this.world = world;
    this.broker = broker;
    this.store = new JdbcIdempotencyStore(broker, new SecureRandom());
    this.ledger = new JdbcBudgetLedger(ledgerData);
    this.transport =
        new ConstrainedTransport(
            ApprovedDestination.fromBaseUrl(
                PAYMENTS.id(), baseUrl, List.of(Cidr.parse(Pipeline.PROVIDER_RANGE)), List.of()),
            () -> world.p.executorProviderKey,
            resolver,
            Duration.ofSeconds(2),
            Duration.ofSeconds(3));
    this.adapter = new RefundAdapter(transport, PAYMENTS, store);
    this.resolver = new RefundTargetResolver(adapter);
    this.decisions = decisions;
  }

  static RefundCreateArguments refund(String order, long minor) {
    return new RefundCreateArguments(
        new ResourceId(order), new Money(minor, "USD"), RefundReason.DAMAGED);
  }

  static ActionIdentity identity(String run) {
    return new ActionIdentity(
        SampleContracts.TENANT,
        SampleContracts.INITIATOR,
        SampleContracts.WORKLOAD,
        new RunId(run),
        Optional.empty(),
        List.of());
  }

  /** The current trusted task snapshot, read from the task records. */
  TaskSnapshot snapshot(TaskContract current) throws SQLException {
    Map<String, Object> row =
        world
            .query(
                "select lifecycle_state, lifecycle_generation, current_contract_version"
                    + " from fuzegate.tasks where task_id = ?",
                current.taskId().value())
            .get(0);
    return new TaskSnapshot(
        current.taskId(),
        current.tenant(),
        TaskLifecycleState.valueOf((String) row.get("lifecycle_state")),
        ((Number) row.get("lifecycle_generation")).longValue(),
        ((Number) row.get("current_contract_version")).longValue(),
        current.contractDigest(),
        current.environment(),
        current.validity().notBefore(),
        current.validity().expiresAt());
  }

  /**
   * A refund prepared up to READY: resolved, claimed, decided (not denied) and bound; or the
   * attempt that stopped before that.
   *
   * @param stopped the attempt, if it stopped before READY
   * @param action the trusted resolved action
   * @param resolved its trusted resolution
   * @param downstream the stored downstream key
   * @param callerKey caller key
   * @param started start (System.nanoTime)
   * @param decision the policy decision, once one was made
   */
  record Prepared(
      Optional<Attempt> stopped,
      ResolvedAction action,
      ResolvedRefund resolved,
      String downstream,
      String callerKey,
      long started,
      Optional<PolicyDecision> decision) {

    String actionId() {
      return action.actionId().value();
    }
  }

  /** Runs before every send (a barrier hook for deterministic interleavings). */
  volatile Runnable beforeSend = () -> {};

  /**
   * Resolution, idempotency claim, policy decision and binding, up to READY. {@code bound} is the
   * contract version the request is bound to; {@code current} the task's current version (they
   * differ after an amendment).
   */
  Prepared prepare(
      TaskContract bound,
      TaskContract current,
      String run,
      String order,
      long minor,
      String callerKey,
      long boundGeneration)
      throws SQLException {
    return prepare(bound, current, run, order, minor, callerKey, boundGeneration, false);
  }

  /**
   * Phase 7: the same flow, but a decision that requires approval leaves the action in
   * AWAITING_APPROVAL for the control plane (no stand-in approval).
   */
  Prepared awaitingApproval(
      TaskContract task, String run, String order, long minor, long generation)
      throws SQLException {
    return prepare(task, task, run, order, minor, "idem-" + UUID.randomUUID(), generation, true);
  }

  private Prepared prepare(
      TaskContract bound,
      TaskContract current,
      String run,
      String order,
      long minor,
      String callerKey,
      long boundGeneration,
      boolean holdForApproval)
      throws SQLException {
    long started = System.nanoTime();
    RefundCreateArguments args = refund(order, minor);
    Resolution<ResolvedRefund> resolution =
        resolver.resolve(bound, Environment.SANDBOX, args, List.of());
    if (resolution instanceof Resolution.Rejected<ResolvedRefund> rejected) {
      return stopped(
          done(
              callerKey,
              order,
              minor,
              Stage.RESOLUTION_DENIED,
              rejected.reason().name(),
              null,
              null,
              started));
    }
    ResolvedRefund resolved = ((Resolution.Resolved<ResolvedRefund>) resolution).value();

    RequestId requestId = new RequestId("req-" + UUID.randomUUID());
    IdempotencyKey key = new IdempotencyKey(callerKey);
    Digest digest =
        new ActionProposal(requestId, key, Optional.empty(), args, Optional.empty())
            .requestDigest();
    IdempotencyScope scope =
        new IdempotencyScope(
            SampleContracts.TENANT,
            SampleContracts.INITIATOR,
            SampleContracts.WORKLOAD,
            Operation.REFUND_CREATE,
            key);
    IdempotencyRecord record;
    switch (store.claim(scope, requestId, digest, RETENTION)) {
      case IdempotencyClaim.Conflict _ -> {
        return stopped(
            done(
                callerKey,
                order,
                minor,
                Stage.IDEMPOTENCY_CONFLICT,
                "CONFLICT",
                null,
                null,
                started));
      }
      case IdempotencyClaim.Existing existing -> {
        return stopped(
            done(
                callerKey,
                order,
                minor,
                Stage.IDEMPOTENT_REPLAY,
                "EXISTING",
                existing.record().action().value(),
                existing.record().downstreamKey().value(),
                started));
      }
      case IdempotencyClaim.Created created -> record = created.record();
    }
    String actionId = record.action().value();
    String downstream = record.downstreamKey().value();

    ResolvedAction action =
        new ResolvedAction(
            record.action(),
            requestId,
            key,
            digest,
            identity(run),
            new TaskBindingRef(bound.taskId(), bound.contractVersion(), bound.contractDigest()),
            RefundAdapter.ADAPTER,
            args,
            resolved.targets(),
            Optional.of(resolved.destination()),
            List.of(Capability.SPEND_MONEY),
            List.of(DataClass.PAYMENT, DataClass.CUSTOMER_PII),
            new EffectEstimate(
                Optional.of(args.amount()), 1, 1, 0, Reversibility.IRREVERSIBLE, true),
            Instant.now().truncatedTo(ChronoUnit.MILLIS));
    world.owner(
        "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = ?,"
            + " contract_digest = ?, lifecycle_generation = ? where action_id = ?",
        action.actionDigest().value(),
        bound.taskId().value(),
        bound.contractVersion(),
        bound.contractDigest().value(),
        boundGeneration,
        actionId);

    PolicyDecision decision =
        decisions.decide(
            new PolicyRequest(
                new RunContext(
                    SampleContracts.TENANT,
                    SampleContracts.WORKLOAD,
                    new RunId(run),
                    SampleContracts.INITIATOR,
                    Environment.SANDBOX),
                CapabilityRegistry.PAYMENTS_ADAPTER,
                Operation.REFUND_CREATE,
                new Target(
                    ResourceKind.ORDER,
                    new ResourceId(order),
                    Optional.of(resolved.snapshot().customer()),
                    Optional.of(args.amount())),
                new TaskState.Bound(action.task(), boundGeneration, snapshot(current), current),
                FULL_AUTHORITY,
                List.of(),
                Instant.now()));
    if (decision.denied()) {
      move(actionId, "DENIED");
      return stopped(
          done(
              callerKey,
              order,
              minor,
              Stage.POLICY_DENIED,
              decision.reason().name(),
              actionId,
              downstream,
              started));
    }
    if (holdForApproval) {
      move(actionId, "VALIDATED", "AWAITING_APPROVAL");
      return new Prepared(
          Optional.empty(),
          action,
          resolved,
          downstream,
          callerKey,
          started,
          Optional.of(decision));
    }
    // The exact-action approval the decision requires is Phase 7; the owning role records it.
    move(actionId, "VALIDATED", "AWAITING_APPROVAL", "READY");
    return new Prepared(
        Optional.empty(), action, resolved, downstream, callerKey, started, Optional.of(decision));
  }

  JdbcBudgetLedger.ReservationRequest request(Prepared prepared) {
    return new JdbcBudgetLedger.ReservationRequest(
        prepared.action(),
        RefundAdapter.SUPPORT,
        RefundAdapter.COST,
        Optional.of(prepared.resolved().snapshot().recipient()));
  }

  /** Reserves; a denial moves the action to DENIED. Empty when reserved (dispatch next). */
  Optional<Attempt> reserve(Prepared prepared) throws SQLException {
    String actionId = prepared.actionId();
    switch (ledger.reserve(request(prepared))) {
      case JdbcBudgetLedger.Denied denied -> {
        if (currentState(actionId).equals("READY")) {
          move(actionId, "DENIED");
        }
        return Optional.of(finish(prepared, Stage.BUDGET_DENIED, denied.reason().name()));
      }
      case JdbcBudgetLedger.AlreadyReserved already -> {
        return Optional.of(finish(prepared, Stage.ALREADY_RESERVED, already.state().name()));
      }
      case JdbcBudgetLedger.Reserved _ -> {
        return Optional.empty();
      }
    }
  }

  /** Intent, dispatch through the adapter, then settlement, release or UNKNOWN hold. */
  Attempt dispatch(Prepared prepared) throws SQLException {
    String actionId = prepared.actionId();
    ResolvedAction action = prepared.action();
    world.owner(
        "insert into fuzegate.execution_intents (intent_id, action_id, attempt_number, tenant_id,"
            + " task_id, contract_version, contract_digest, lifecycle_generation, envelope_digest,"
            + " reservation_id, provider_idempotency_key, committed_at, canonical_body)"
            + " select ?, action_id, 1, tenant_id, task_id, contract_version, contract_digest,"
            + " lifecycle_generation, ?, reservation_id, ?, now(), '\\x7b7d'::bytea"
            + " from fuzegate.reservations where action_id = ?",
        "int-" + actionId,
        SampleContracts.ZERO_DIGEST.value(),
        prepared.downstream(),
        actionId);
    move(actionId, "INTENT_COMMITTED", "DISPATCHING");
    beforeSend.run();
    RefundCreateArguments args = (RefundCreateArguments) action.arguments();
    RefundAdapter.Outcome outcome = adapter.send(action, prepared.resolved());
    return switch (outcome) {
      case RefundAdapter.Succeeded ok -> {
        move(actionId, "SUCCEEDED");
        expectApplied(
            ledger.settle(action.actionId(), Optional.of(args.amount()), OptionalLong.of(1)));
        yield finish(prepared, Stage.SUCCEEDED, ok.refundId().value());
      }
      case RefundAdapter.NoEffect none -> {
        move(actionId, "FAILED_NO_EFFECT");
        expectApplied(ledger.release(action.actionId()));
        yield finish(prepared, Stage.NO_EFFECT, none.reason());
      }
      case RefundAdapter.Unknown unknown -> {
        move(actionId, "UNKNOWN");
        expectApplied(ledger.holdUnknown(action.actionId()));
        yield finish(prepared, Stage.UNKNOWN, unknown.reason());
      }
      case RefundAdapter.Accepted _ -> {
        // A pending provider job: the effect is not established yet (Phase 10).
        move(actionId, "UNKNOWN");
        expectApplied(ledger.holdUnknown(action.actionId()));
        yield finish(prepared, Stage.UNKNOWN, "PROVIDER_ACCEPTED_ASYNC");
      }
      case RefundAdapter.Refused refused -> {
        move(actionId, "FAILED_NO_EFFECT");
        expectApplied(ledger.release(action.actionId()));
        yield finish(prepared, Stage.SEND_REFUSED, refused.reason().name());
      }
    };
  }

  /** The whole flow for one refund. */
  Attempt attempt(
      TaskContract bound,
      TaskContract current,
      String run,
      String order,
      long minor,
      String callerKey,
      long boundGeneration)
      throws SQLException {
    Prepared prepared = prepare(bound, current, run, order, minor, callerKey, boundGeneration);
    if (prepared.stopped().isPresent()) {
      return prepared.stopped().get();
    }
    Optional<Attempt> denied = reserve(prepared);
    return denied.isPresent() ? denied.get() : dispatch(prepared);
  }

  private static Prepared stopped(Attempt attempt) {
    return new Prepared(
        Optional.of(attempt), null, null, null, attempt.callerKey(), 0, Optional.empty());
  }

  private Attempt finish(Prepared prepared, Stage stage, String detail) {
    RefundCreateArguments args = (RefundCreateArguments) prepared.action().arguments();
    return done(
        prepared.callerKey(),
        args.orderId().value(),
        args.amount().minorUnits(),
        stage,
        detail,
        prepared.actionId(),
        prepared.downstream(),
        prepared.started());
  }

  /** Same as {@link #attempt} with the bound contract current and generation 2. */
  Attempt attempt(TaskContract task, String run, String order, long minor, String callerKey)
      throws SQLException {
    return attempt(task, task, run, order, minor, callerKey, 2);
  }

  /**
   * Authoritative reconciliation of an UNKNOWN attempt from the provider's record of its downstream
   * key. Returns the reservation state it reached, or UNKNOWN when the provider cannot answer.
   */
  String reconcile(Attempt unknown) throws SQLException {
    String actionId = unknown.actionId().orElseThrow();
    RefundAdapter.Receipt receipt =
        adapter.findByKey(
            SampleContracts.TENANT,
            new dev.fuzegate.domain.idempotency.DownstreamKey(
                unknown.downstreamKey().orElseThrow()));
    String outcome =
        switch (receipt) {
          case RefundAdapter.ReceiptFound _ -> "SUCCEEDED";
          case RefundAdapter.ReceiptAbsent _, RefundAdapter.ReceiptFailed _ -> "FAILED_NO_EFFECT";
          case RefundAdapter.ReceiptPending _, RefundAdapter.ReceiptUnavailable _ -> null;
        };
    if (outcome == null) {
      return "HELD_UNKNOWN";
    }
    world.owner(
        "insert into fuzegate.outcome_receipts (receipt_id, intent_id, action_id, tenant_id,"
            + " task_id, contract_version, contract_digest, lifecycle_generation, outcome, source,"
            + " recorded_at, canonical_body) select ?, ?, action_id, tenant_id, task_id,"
            + " contract_version, contract_digest, lifecycle_generation, ?, 'RECONCILIATION',"
            + " now(), '\\x7b7d'::bytea from fuzegate.reservations where action_id = ?",
        "rcp-" + UUID.randomUUID(),
        "int-" + actionId,
        outcome,
        actionId);
    move(actionId, "RECONCILED");
    JdbcBudgetLedger.Resolution applied =
        outcome.equals("SUCCEEDED")
            ? ledger.settle(
                new dev.fuzegate.contracts.model.ActionId(actionId),
                Optional.of(new Money(unknown.minor(), "USD")),
                OptionalLong.of(1))
            : ledger.release(new dev.fuzegate.contracts.model.ActionId(actionId));
    expectApplied(applied);
    return ((JdbcBudgetLedger.Applied) applied).state().name();
  }

  String currentState(String actionId) throws SQLException {
    return (String)
        world
            .query("select state from fuzegate.actions where action_id = ?", actionId)
            .get(0)
            .get("state");
  }

  /** The owning role moves the action (standing in for the executor and later phases). */
  void move(String actionId, String... states) throws SQLException {
    for (String state : states) {
      world.owner(
          "update fuzegate.actions set state = ?, state_version = state_version + 1"
              + " where action_id = ?",
          state,
          actionId);
    }
  }

  private static void expectApplied(JdbcBudgetLedger.Resolution resolution) {
    if (!(resolution instanceof JdbcBudgetLedger.Applied)) {
      throw new IllegalStateException("ledger refused: " + resolution);
    }
  }

  private Attempt done(
      String callerKey,
      String order,
      long minor,
      Stage stage,
      String detail,
      String actionId,
      String downstream,
      long started) {
    return new Attempt(
        name,
        callerKey,
        order,
        minor,
        stage,
        detail,
        Optional.ofNullable(actionId),
        Optional.ofNullable(downstream),
        started,
        System.nanoTime());
  }

  static Set<Stage> effectStages() {
    return Set.of(Stage.SUCCEEDED);
  }
}
