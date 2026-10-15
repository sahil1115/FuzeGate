package dev.fuzegate.e2e;

import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.broker.policy.PolicyRuntime;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.OutcomeReceipt;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.DecisionId;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.GrantId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.IntentId;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ReceiptId;
import dev.fuzegate.contracts.model.ReceiptSource;
import dev.fuzegate.contracts.model.ReservationId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.approval.GrantIssuer;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.human.MfaAssurance;
import dev.fuzegate.control.human.VerifiedHuman;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.domain.approval.Amounts;
import dev.fuzegate.domain.approval.ApprovalFixture;
import dev.fuzegate.domain.approval.ApprovalRequirement;
import dev.fuzegate.domain.approval.ApprovalRules;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.domain.approval.DecisionFacts;
import dev.fuzegate.domain.evidence.EvidenceChain;
import dev.fuzegate.domain.evidence.EvidenceRecord;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.domain.task.admin.TaskTemplate;
import dev.fuzegate.e2e.RefundWorker.Prepared;
import dev.fuzegate.executor.credential.CredentialProvider;
import dev.fuzegate.executor.credential.DevelopmentFileCredentialProvider;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import dev.fuzegate.executor.kill.JdbcKillLiveness;
import dev.fuzegate.executor.kill.KillLiveness;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantSigning;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.policy.decision.PolicyDecision;
import dev.fuzegate.testing.DbRole;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import javax.sql.DataSource;

/**
 * TEST-ONLY Phase 8 scenario harness: its own migrated database, trusted registry records, a real
 * Cedar policy runtime, the Phase 7 approval service, and the durable prerequisites the broker's
 * Phase 9/10 transaction will write (decision, grant claim, intent), written here by the owning
 * role and the broker role. The executor under test is the production {@link RefundDispatcher} with
 * its own database role, credential provider and constrained transport to the real synthetic
 * provider (or a fault-injecting proxy in front of it).
 */
final class DispatchHarness implements AutoCloseable {

  static final ExecutorId EXECUTOR = new ExecutorId("executor-refunds-01");
  static final DestinationId PAYMENTS = new DestinationId("dest-synthetic-payments");
  static final String CUSTOMER = "cust-p8";
  static final String ISSUER = "https://idp.test";
  static final String ALICE = "user-alice";
  static final String RUN = "run-p8-1";

  static final TaskTemplate TEMPLATE = TaskFixture.template(new TenantId(B2World.TENANT));

  final B2World world;
  final PolicyRuntime runtime;
  final RefundWorker worker;
  final KeyPair grantKeys = GrantSigning.generate();
  final GrantKeys.Trust trust;
  final ApprovalService approvals;
  final Path credentialFile;
  final List<RefundDispatcher> dispatchers = new ArrayList<>();

  /**
   * A refund taken through approval, the decision record and reservation, with its dispatch order
   * built but not yet committed.
   *
   * @param prepared the prepared action (resolution, decision, keys)
   * @param order the dispatch order (the intent to commit and the resolved action)
   * @param decision the recorded decision
   * @param grant the grant id, if the path had one
   * @param grantPayload the grant's payload digest, if the path had one
   */
  record Ready(
      Prepared prepared,
      DispatchOrder order,
      Decision decision,
      Optional<GrantId> grant,
      Optional<Digest> grantPayload) {}

  /**
   * A refund whose dispatch-ready commit landed (Phase 9: attempt, claim, intent, outbox).
   *
   * @param ready what was committed
   */
  record Committed(Ready ready) {

    Prepared prepared() {
      return ready.prepared();
    }

    DispatchOrder order() {
      return ready.order();
    }

    Decision decision() {
      return ready.decision();
    }

    Optional<GrantId> grant() {
      return ready.grant();
    }

    String actionId() {
      return ready.prepared().actionId();
    }

    String orderId() {
      return ((RefundCreateArguments) ready.prepared().action().arguments()).orderId().value();
    }
  }

  /**
   * A claim taken directly through the claim function, as a worker that then stops would.
   *
   * @param intentId the claimed intent
   * @param owner the claim owner
   * @param token the fencing token
   */
  record SqlClaim(String intentId, String owner, long token) {}

  DispatchHarness(String name, boolean killSwitch) throws SQLException, IOException {
    this.world = new B2World(name, B2World.onlyBinding(Map.of()));
    registry(killSwitch);
    this.runtime = world.policyRuntime(world.baselineBundles());
    if (!runtime.ready()) {
      throw new IllegalStateException("policy runtime not ready");
    }
    this.worker =
        new RefundWorker(
            "worker-" + name, world, world.dataSource(DbRole.BROKER), runtime.decisions());
    this.trust = new GrantKeys.Trust(Map.of("grant-p8-k1", grantKeys.getPublic()));
    this.approvals =
        new ApprovalService(
            new Transactions(world.dataSource(DbRole.CONTROL)),
            new GrantIssuer(
                new GrantKeys.Signer("grant-p8-k1", grantKeys.getPrivate()), Duration.ofMinutes(5)),
            new ApprovalService.Settings(Duration.ofMinutes(15), 100, 100));
    this.credentialFile = Files.createTempFile("fuzegate-p8-provider", ".key");
    Files.writeString(credentialFile, world.p.executorProviderKey, StandardCharsets.US_ASCII);
    if (killSwitch && FIXTURE_LEASES) {
      renewLeases();
      var _ =
          leaseTicks.scheduleWithFixedDelay(
              () -> {
                if (leasing) {
                  try {
                    renewLeases();
                  } catch (SQLException | RuntimeException e) {
                    // The next tick retries; a lapsed lease only denies (fail closed).
                  }
                }
              },
              5,
              5,
              java.util.concurrent.TimeUnit.SECONDS);
    }
  }

  // ------------------------------------------------------------------------------ kill leases

  /**
   * TEST-ONLY (local demo, ADR-0021 note): {@code false} turns the kill-lease fixture off entirely,
   * so that a separate supervisor process is the only lease renewer. Unset, it is on as before.
   */
  static final String FIXTURE_LEASES_PROPERTY = "fuzegate.test.fixture-leases";

  private static final boolean FIXTURE_LEASES =
      !"false".equals(System.getProperty(FIXTURE_LEASES_PROPERTY));

  /**
   * TEST-ONLY kill-lease fixture (Phase 11): renews every LIVE tenant's lease at its current
   * generation through the supervisor's own function, as the supervisor's lease keeper does, every
   * five seconds while {@link #leasing} is on. Tests of lease expiry turn it off.
   */
  private final java.util.concurrent.ScheduledExecutorService leaseTicks =
      java.util.concurrent.Executors.newSingleThreadScheduledExecutor(
          r -> {
            Thread t = new Thread(r, "test-kill-lease");
            t.setDaemon(true);
            return t;
          });

  private volatile boolean leasing = true;

  /** Renews the leases now (as the supervisor role). */
  void renewLeases() throws SQLException {
    try (Connection c = world.connect(DbRole.SUPERVISOR)) {
      B2World.exec(
          c, "select fuzegate.renew_kill_leases('test-lease-fixture', 120, array[]::text[])");
    }
  }

  /** Stops (false) or resumes (true, renewing at once) the lease fixture. */
  void leasing(boolean on) throws SQLException {
    leasing = on;
    if (on) {
      renewLeases();
    }
  }

  // ------------------------------------------------------------------------------ registry

  private void registry(boolean killSwitch) throws SQLException {
    String tenant = B2World.TENANT;
    for (String principal : List.of(TaskFixture.INITIATOR.value(), ALICE)) {
      world.owner(
          "insert into fuzegate.principals (tenant_id, principal_id, status)"
              + " values (?, ?, 'ACTIVE') on conflict do nothing",
          tenant,
          principal);
    }
    world.owner(
        "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
            + " values (?, 'sub-alice', ?, ?, 'ACTIVE')",
        ISSUER,
        tenant,
        ALICE);
    world.owner(
        "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
            + " values (?, ?, 'ACTION_APPROVER', 'refund.create')",
        tenant,
        ALICE);
    world.owner(
        "insert into fuzegate.workloads (workload_id, tenant_id, status)"
            + " values ('wl-support-agent', ?, 'ACTIVE') on conflict do nothing",
        tenant);
    world.owner(
        "insert into fuzegate.runs (run_id, tenant_id, workload_id, initiating_principal,"
            + " environment, status, started_at, expires_at) values (?, ?, 'wl-support-agent', ?,"
            + " 'SANDBOX', 'ACTIVE', now() - interval '1 hour', now() + interval '1 day')",
        RUN,
        tenant,
        TaskFixture.INITIATOR.value());
    world.owner(
        "insert into fuzegate.task_templates (tenant_id, template_id, template_version,"
            + " template_digest, status, canonical_body, reviewed_by)"
            + " values (?, ?, ?, ?, 'REVIEWED', ?, 'user-template-reviewer')",
        tenant,
        TEMPLATE.id().value(),
        TEMPLATE.version(),
        TEMPLATE.digest().value(),
        CanonicalJson.bytes(TEMPLATE.toJson()));
    if (killSwitch) {
      world.owner(
          "insert into fuzegate.kill_switches (tenant_id, generation, state, reason_code)"
              + " values (?, 0, 'LIVE', 'PROVISIONED')",
          tenant);
    }
  }

  /**
   * The next version of a harness task over {@code orders} only, with the same window and author
   * and the reviewed template's own ceilings (harness tasks are written by the owning role with
   * wider ceilings, which a published version must not keep): a narrowing when {@code orders} is a
   * subset.
   */
  static TaskContract next(TaskContract task, List<String> orders) {
    return TaskFixture.contract(
        TEMPLATE,
        task.taskId(),
        task.contractVersion() + 1,
        task.tenant(),
        orders,
        TaskFixture.ceilings(20_000, 10_000, 5),
        task.validity().notBefore(),
        Duration.between(task.validity().notBefore(), task.validity().expiresAt()).toSeconds(),
        task.provenance().createdBy(),
        CUSTOMER);
  }

  /** Another ACTIVE run of the harness workload and initiator (for replay across runs). */
  void run(String run) throws SQLException {
    world.owner(
        "insert into fuzegate.runs (run_id, tenant_id, workload_id, initiating_principal,"
            + " environment, status, started_at, expires_at) values (?, ?, 'wl-support-agent', ?,"
            + " 'SANDBOX', 'ACTIVE', now() - interval '1 hour', now() + interval '1 day')"
            + " on conflict do nothing",
        run,
        B2World.TENANT,
        TaskFixture.INITIATOR.value());
  }

  /** A trusted assignment of the task to another run of the same workload. */
  void bind(TaskContract task, String run) throws SQLException {
    bind(task.taskId(), run);
  }

  /**
   * A trusted assignment with its canonical binding record (the broker parses it strictly; Phase 10
   * reads assignments through the broker's own task records).
   */
  void bind(TaskId task, String run) throws SQLException {
    dev.fuzegate.contracts.task.TaskBinding binding =
        new dev.fuzegate.contracts.task.TaskBinding(
            new dev.fuzegate.contracts.model.BindingId("bind-" + UUID.randomUUID()),
            new TenantId(B2World.TENANT),
            task,
            new dev.fuzegate.contracts.model.WorkloadId("wl-support-agent"),
            new dev.fuzegate.contracts.model.RunId(run),
            TaskFixture.INITIATOR,
            dev.fuzegate.contracts.model.Environment.SANDBOX,
            TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, "wf-p8"),
            Instant.now().truncatedTo(ChronoUnit.MILLIS),
            Optional.empty());
    world.owner(
        "insert into fuzegate.task_bindings (binding_id, tenant_id, task_id, workload_id, run_id,"
            + " initiating_principal, environment, bound_by_type, bound_by_id, bound_at,"
            + " canonical_body) values (?, ?, ?, 'wl-support-agent', ?, ?, 'SANDBOX',"
            + " 'TRUSTED_WORKFLOW', 'wf-p8', ?, ?)",
        binding.id().value(),
        B2World.TENANT,
        task.value(),
        run,
        TaskFixture.INITIATOR.value(),
        java.sql.Timestamp.from(binding.boundAt()),
        CanonicalJson.bytes(binding.toJson()));
  }

  /** An ACTIVE task (generation 2) of the reviewed template, bound to the run. */
  TaskContract task(List<String> orders) throws SQLException {
    return task(orders, Duration.ofDays(2), false, TaskFixture.ceilings(40_000, 10_000, 10));
  }

  /**
   * An ACTIVE task within the reviewed template's own ceilings (so a resumption's fresh validation
   * passes), ending {@code remaining} from now; with {@code refundCompletion} its completion
   * conditions are a recorded refund for each order (trusted evidence can complete it).
   */
  TaskContract task(List<String> orders, Duration remaining, boolean refundCompletion)
      throws SQLException {
    return task(orders, remaining, refundCompletion, TaskFixture.ceilings(20_000, 10_000, 5));
  }

  private TaskContract task(
      List<String> orders,
      Duration remaining,
      boolean refundCompletion,
      dev.fuzegate.contracts.task.TaskCeilings ceilings)
      throws SQLException {
    TaskId id = new TaskId("task-p8-" + UUID.randomUUID());
    TaskContract fixture =
        TaskFixture.contract(
            TEMPLATE,
            id,
            1,
            new TenantId(B2World.TENANT),
            orders,
            ceilings,
            Instant.now().minusSeconds(3_600).truncatedTo(ChronoUnit.MILLIS),
            3_600 + remaining.toSeconds(),
            TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, "user-author-01"),
            CUSTOMER);
    TaskContract contract =
        refundCompletion
            ? new TaskContract(
                fixture.taskId(),
                fixture.contractVersion(),
                fixture.tenant(),
                fixture.initiatingPrincipal(),
                fixture.workloads(),
                fixture.lineage(),
                fixture.environment(),
                fixture.objective(),
                fixture.allowedOperations(),
                fixture.prohibitedOperations(),
                fixture.resources(),
                fixture.destinations(),
                fixture.ceilings(),
                fixture.approvalObligations(),
                fixture.validity(),
                orders.stream()
                    .map(
                        o ->
                            new dev.fuzegate.contracts.task.TaskTerms.CompletionCondition(
                                dev.fuzegate.contracts.model.CompletionConditionType
                                    .REFUND_RECORDED_FOR_ORDER,
                                Optional.of(
                                    new dev.fuzegate.contracts.model.ResourceRef(
                                        dev.fuzegate.contracts.model.ResourceKind.ORDER,
                                        new dev.fuzegate.contracts.model.ResourceId(o)))))
                    .toList(),
                fixture.provenance())
            : fixture;
    world.owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, 1, ?, ?, ?, 'SANDBOX', ?)",
        id.value(),
        B2World.TENANT,
        contract.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        CanonicalJson.bytes(contract.toJson()));
    world.owner(
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        id.value(),
        B2World.TENANT,
        id.value());
    event(id, null, "DRAFT", 1);
    world.owner(
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
            + " where task_id = ?",
        id.value());
    event(id, "DRAFT", "ACTIVE", 2);
    bind(id, RUN);
    return contract;
  }

  void event(TaskId task, String from, String to, long generation) throws SQLException {
    world.owner(
        "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
            + " contract_version, from_state, to_state, from_generation, to_generation,"
            + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
            + " values (?, ?, ?, 1, ?, ?, ?, ?, 'TRUSTED_WORKFLOW', 'wf-p8', 'P8_FIXTURE',"
            + " now() - interval '1 minute', '\\x7b7d'::bytea)",
        "evt-" + UUID.randomUUID(),
        B2World.TENANT,
        task.value(),
        from,
        to,
        generation - 1,
        generation);
  }

  // ------------------------------------------------------------------------------ approvals

  static HumanPrincipal alice() {
    return new HumanPrincipal(
        new TenantId(B2World.TENANT),
        new PrincipalId(ALICE),
        new VerifiedHuman(
            ISSUER,
            "sub-alice",
            Instant.now().minusSeconds(10),
            MfaAssurance.DEVELOPMENT_SIMULATED,
            Instant.now().plusSeconds(300)));
  }

  static MutableStateBinding state(Prepared prepared, PolicyRef policy, long generation) {
    return state(prepared, policy, 0, generation);
  }

  static MutableStateBinding state(
      Prepared prepared, PolicyRef policy, long killGeneration, long generation) {
    return new MutableStateBinding(
        prepared.resolved().resourceVersions(), policy, 0, killGeneration, generation);
  }

  static ApprovalEnvelope approvalEnvelope(Prepared prepared, PolicyRef policy, long generation) {
    return approvalEnvelope(prepared, policy, 0, generation);
  }

  static ApprovalEnvelope approvalEnvelope(
      Prepared prepared, PolicyRef policy, long killGeneration, long generation) {
    ResolvedAction action = prepared.action();
    ApprovalRequirement requirement =
        ApprovalRequirement.of(List.of(ApprovalFixture.PRIVILEGED), action.effect()).orElseThrow();
    return new ApprovalEnvelope(
        action.actionId(),
        action.actionDigest(),
        action.identity(),
        action.task(),
        state(prepared, policy, killGeneration, generation),
        new EffectCeiling(
            action.effect().maxAmount(),
            action.effect().maxRecords(),
            action.effect().maxRecipients()),
        EXECUTOR,
        requirement.tier());
  }

  /**
   * A refund through the whole pre-dispatch flow and the broker's atomic dispatch-ready commit
   * (Phase 9): approval (the real control service), the stand-in move to READY, the ledger
   * reservation, the decision record, then {@code fuzegate.commit_dispatch_intent} as the broker
   * role, which claims the grant for attempt 1, writes the intent and enqueues the outbox entry.
   * With {@code approval} false, the decision is ALLOW and no grant is involved.
   */
  Committed committed(TaskContract task, String order, long minor, boolean approval)
      throws SQLException {
    Ready ready = ready(task, order, minor, approval);
    IntentCommitter.Outcome outcome = commit(ready);
    if (!(outcome instanceof IntentCommitter.Committed)) {
      throw new IllegalStateException("commit: " + outcome);
    }
    return new Committed(ready);
  }

  /**
   * TEST-ONLY crafted durable state, for the executor's own checks: the Phase 8 stand-in path. The
   * broker role claims the grant, and the owning role writes the intent and the outbox entry and
   * moves the action, bypassing the checks of the atomic commit (which would refuse, for example, a
   * tenant without kill state).
   */
  Committed staged(TaskContract task, String order, long minor, boolean approval)
      throws SQLException {
    Ready ready = ready(task, order, minor, approval);
    if (ready.grant().isPresent()) {
      String claimed =
          claim(
              ready.grant().get().value(),
              ready.grantPayload().orElseThrow().value(),
              ready.order().intent().id().value());
      if (!claimed.equals("CLAIMED")) {
        throw new IllegalStateException("claim: " + claimed);
      }
    }
    insertIntent(ready.order());
    worker.move(ready.prepared().actionId(), "INTENT_COMMITTED");
    return new Committed(ready);
  }

  /**
   * A refund awaiting approval: resolved and decided by the real resolver and decision point, with
   * its approval request opened (the broker's Phase 10 step 7, done here by the harness).
   *
   * @param prepared the prepared action
   * @param decision the policy decision (REQUIRE_APPROVAL)
   * @param envelope the approval envelope bound when the request was opened
   * @param approvalId the opened approval request
   */
  record Pending(
      Prepared prepared, PolicyDecision decision, ApprovalEnvelope envelope, String approvalId) {

    String actionId() {
      return prepared.actionId();
    }

    RefundCreateArguments arguments() {
      return (RefundCreateArguments) prepared.action().arguments();
    }

    String order() {
      return arguments().orderId().value();
    }
  }

  /**
   * TEST-ONLY: the tenant kill generation new refunds are bound to (0 unless a test moved the
   * tenant's kill state, for example a kill and a human recovery).
   */
  long killGeneration;

  /** A refund of the harness run, awaiting approval (see {@link Pending}). */
  Pending pending(TaskContract task, String order, long minor) throws SQLException {
    return pending(task, RUN, order, minor);
  }

  /** A refund of {@code run} (which must be bound to the task), awaiting approval. */
  Pending pending(TaskContract task, String run, String order, long minor) throws SQLException {
    Prepared prepared = worker.awaitingApproval(task, run, order, minor, 2);
    if (prepared.stopped().isPresent()) {
      throw new IllegalStateException("prepare stopped: " + prepared.stopped().get());
    }
    PolicyDecision policyDecision = prepared.decision().orElseThrow();
    ApprovalEnvelope envelope =
        approvalEnvelope(prepared, policyDecision.policy().orElseThrow(), killGeneration, 2);
    String approvalId =
        approvals
            .open(
                new ApprovalService.OpenRequest(
                    envelope,
                    prepared.action(),
                    prepared.resolved(),
                    facts(policyDecision, 0),
                    Optional.empty()))
            .approvalId();
    return new Pending(prepared, policyDecision, envelope, approvalId);
  }

  /** The decision facts the approval request records, with a trusted risk revision. */
  static DecisionFacts facts(PolicyDecision decision, long riskRevision) {
    return new DecisionFacts(
        decision.outcome(),
        decision.reason().name(),
        decision.obligations(),
        decision.policy().orElseThrow(),
        List.copyOf(decision.determiningPolicies()),
        "NONE",
        riskRevision);
  }

  /** The trusted preview digest the approver reviews. */
  Digest reviewedPreview(String approvalId) {
    return new Digest(
        ((JsonString)
                approvals
                    .view(alice(), approvalId)
                    .json()
                    .get("trusted_preview_digest")
                    .orElseThrow())
            .value());
  }

  /** The typed confirmation of the key fields (target and amount). */
  static Map<ConfirmationField, String> confirmation(Pending p) {
    return Map.of(
        ConfirmationField.TARGET,
        p.order(),
        ConfirmationField.AMOUNT,
        Amounts.display(p.arguments().amount()));
  }

  /** Alice approves in process (the control API's service, without HTTP). */
  void approve(Pending p) {
    approvals.decide(
        alice(),
        p.approvalId(),
        ApprovalRules.Decision.APPROVE,
        reviewedPreview(p.approvalId()),
        confirmation(p));
  }

  /** The grant an approval produced (grant_id, payload_digest, revoked_at, consumed_by...). */
  Optional<Map<String, Object>> grantOf(String approvalId) throws SQLException {
    List<Map<String, Object>> rows =
        world.query(
            "select grant_id, payload_digest, revoked_at, consumed_by_attempt_id,"
                + " consumed_by_intent_id from fuzegate.approval_grants where approval_id = ?",
            approvalId);
    return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
  }

  String approvalStatus(String approvalId) throws SQLException {
    return (String)
        world
            .query(
                "select status from fuzegate.approval_requests where approval_id = ?", approvalId)
            .get(0)
            .get("status");
  }

  /** After approval: the stand-in move to READY, the reservation, the decision and the order. */
  Ready ready(Pending p) throws SQLException {
    worker.move(p.actionId(), "READY");
    reserve(p.prepared());
    return reserved(p);
  }

  /** The decision record and dispatch order of an approved action that is already reserved. */
  Ready reserved(Pending p) throws SQLException {
    Map<String, Object> grant =
        grantOf(p.approvalId())
            .orElseThrow(() -> new IllegalStateException("no grant for " + p.approvalId()));
    return order(
        p.prepared(),
        p.decision(),
        Optional.of(new GrantId((String) grant.get("grant_id"))),
        Optional.of(new Digest((String) grant.get("payload_digest"))),
        Optional.of(p.envelope().digest()),
        EXECUTOR);
  }

  /** Everything up to the dispatch-ready commit: approval, reservation, decision, the order. */
  Ready ready(TaskContract task, String order, long minor, boolean approval) throws SQLException {
    if (approval) {
      Pending p = pending(task, order, minor);
      approve(p);
      return ready(p);
    }
    Prepared prepared = worker.awaitingApproval(task, RUN, order, minor, 2);
    if (prepared.stopped().isPresent()) {
      throw new IllegalStateException("prepare stopped: " + prepared.stopped().get());
    }
    worker.move(prepared.actionId(), "READY");
    reserve(prepared);
    return order(
        prepared,
        prepared.decision().orElseThrow(),
        Optional.empty(),
        Optional.empty(),
        Optional.empty(),
        EXECUTOR);
  }

  /**
   * The decision record and the attempt-1 dispatch order of a reserved action. The grant, its
   * payload digest and the approval envelope digest are whatever the caller names (a replay test
   * names another action's), and so is the executor the envelope is addressed to.
   */
  Ready order(
      Prepared prepared,
      PolicyDecision policyDecision,
      Optional<GrantId> grant,
      Optional<Digest> grantPayload,
      Optional<Digest> approvalDigest,
      ExecutorId executor)
      throws SQLException {
    PolicyRef policy = policyDecision.policy().orElseThrow();
    boolean approval = grant.isPresent();
    String attemptId = "att-1-" + prepared.actionId();
    Decision decision =
        new Decision(
            new DecisionId("dec-" + UUID.randomUUID()),
            prepared.action().actionId(),
            prepared.action().actionDigest(),
            new TenantId(B2World.TENANT),
            prepared.action().task(),
            2,
            approval ? DecisionOutcome.REQUIRE_APPROVAL : DecisionOutcome.ALLOW,
            List.of(policyDecision.reason().name()),
            approval ? policyDecision.obligations() : List.of(),
            policy,
            0,
            Instant.now().truncatedTo(ChronoUnit.MILLIS));
    recordDecision(decision);
    String reservation =
        (String)
            world
                .query(
                    "select reservation_id from fuzegate.reservations where action_id = ?",
                    prepared.actionId())
                .get(0)
                .get("reservation_id");
    ExecutionEnvelope envelope =
        new ExecutionEnvelope(
            prepared.action().actionId(),
            prepared.action().actionDigest(),
            new TenantId(B2World.TENANT),
            prepared.action().task(),
            state(prepared, policy, killGeneration, 2),
            executor,
            new ReservationId(reservation),
            grant,
            approvalDigest,
            new IdempotencyKey(prepared.downstream()),
            Instant.now().plusSeconds(300).truncatedTo(ChronoUnit.MILLIS));
    ExecutionIntent intent = intent(attemptId, envelope, 1);
    return new Ready(
        prepared, new DispatchOrder(intent, prepared.action()), decision, grant, grantPayload);
  }

  /** The broker's atomic dispatch-ready commit (Phase 9), as the broker role. */
  IntentCommitter.Outcome commit(Ready ready) {
    return new IntentCommitter(world.dataSource(DbRole.BROKER))
        .commit(ready.order(), ready.grantPayload());
  }

  /** Runs the commit function in the caller's open transaction (for ordering tests). */
  String commitIn(Connection c, Ready ready) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement("select fuzegate.commit_dispatch_intent(?, ?, ?)")) {
      s.setBytes(1, CanonicalJson.bytes(ready.order().toJson()));
      s.setBytes(2, CanonicalJson.bytes(ready.order().intent().toJson()));
      s.setString(3, ready.grantPayload().map(Digest::value).orElse(null));
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        return rows.getString(1);
      }
    }
  }

  /** The broker's grant claim for another attempt id (the claim-first protocol). */
  String claim(Ready ready, String attemptId) throws SQLException {
    return claim(
        ready.grant().orElseThrow().value(), ready.grantPayload().orElseThrow().value(), attemptId);
  }

  DispatchRecovery recovery() {
    return new DispatchRecovery(world.dataSource(DbRole.BROKER));
  }

  static ExecutionIntent intent(String attemptId, ExecutionEnvelope envelope, long attempt) {
    return new ExecutionIntent(
        new IntentId(attemptId),
        envelope,
        envelope.digest(),
        attempt,
        Instant.now().truncatedTo(ChronoUnit.MILLIS));
  }

  private void reserve(Prepared prepared) throws SQLException {
    Optional<RefundWorker.Attempt> denied = worker.reserve(prepared);
    if (denied.isPresent()) {
      throw new IllegalStateException("reservation: " + denied.get());
    }
  }

  /** The broker role claims the grant for one execution attempt (Phase 7 function). */
  String claim(String grantId, String payloadDigest, String attemptId) throws SQLException {
    try (Connection c = world.connect(DbRole.BROKER);
        PreparedStatement s =
            c.prepareStatement("select outcome from fuzegate.claim_approval_grant(?, ?, ?, ?)")) {
      s.setString(1, grantId);
      s.setString(2, payloadDigest);
      s.setString(3, EXECUTOR.value());
      s.setString(4, attemptId);
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        return rows.getString(1);
      }
    }
  }

  void recordDecision(Decision decision) throws SQLException {
    world.owner(
        "insert into fuzegate.decisions (decision_id, action_id, tenant_id, action_digest,"
            + " task_id, contract_version, contract_digest, lifecycle_generation, outcome,"
            + " evaluated_at, canonical_body) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        decision.id().value(),
        decision.actionId().value(),
        decision.tenant().value(),
        decision.actionDigest().value(),
        decision.task().taskId().value(),
        decision.task().contractVersion(),
        decision.task().contractDigest().value(),
        decision.lifecycleGeneration(),
        decision.outcome().wire(),
        Timestamp.from(decision.evaluatedAt()),
        CanonicalJson.bytes(decision.toJson()));
  }

  /**
   * TEST-ONLY: the owning role writes an intent and its outbox entry directly, bypassing the atomic
   * commit's checks, so that the executor's independent checks can be exercised on crafted state.
   * An action has one outbox entry: a second crafted intent of the same action gets none.
   */
  void insertIntent(DispatchOrder order) throws SQLException {
    ExecutionIntent intent = order.intent();
    ExecutionEnvelope e = intent.envelope();
    world.owner(
        "insert into fuzegate.execution_intents (intent_id, action_id, attempt_number, tenant_id,"
            + " task_id, contract_version, contract_digest, lifecycle_generation, envelope_digest,"
            + " reservation_id, grant_id, provider_idempotency_key, committed_at, canonical_body)"
            + " values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        intent.id().value(),
        e.actionId().value(),
        (int) intent.attemptNumber(),
        e.tenant().value(),
        e.task().taskId().value(),
        e.task().contractVersion(),
        e.task().contractDigest().value(),
        e.state().taskLifecycleGeneration(),
        e.digest().value(),
        e.reservation().value(),
        e.grant().map(GrantId::value).orElse(null),
        e.providerIdempotencyKey().value(),
        Timestamp.from(intent.committedAt()),
        CanonicalJson.bytes(intent.toJson()));
    byte[] body = CanonicalJson.bytes(order.toJson());
    world.owner(
        "insert into fuzegate.dispatch_outbox (intent_id, action_id, tenant_id, task_id,"
            + " executor_id, order_body, order_digest, status)"
            + " values (?, ?, ?, ?, ?, ?, fuzegate.record_digest('fuzegate:dispatch-order:v1', ?),"
            + " 'PENDING') on conflict do nothing",
        intent.id().value(),
        e.actionId().value(),
        e.tenant().value(),
        e.task().taskId().value(),
        e.executor().value(),
        body,
        body);
  }

  // ------------------------------------------------------------------------------ outbox

  Map<String, Object> outbox(String intentId) throws SQLException {
    return world
        .query(
            "select status, claim_owner, claim_token, claims, order_digest, last_reason"
                + " from fuzegate.dispatch_outbox where intent_id = ?",
            intentId)
        .get(0);
  }

  long outboxCount(String actionId) throws SQLException {
    return world.single(
        "select count(*) from fuzegate.dispatch_outbox where action_id = ?", actionId);
  }

  /** A worker claims the entry through the claim function (and may then stop). */
  SqlClaim sqlClaim(String intentId, String owner) throws SQLException {
    try (Connection c = world.connect(DbRole.EXECUTOR);
        PreparedStatement s =
            c.prepareStatement(
                "select outcome, claim_token from fuzegate.claim_dispatch_entry(?, ?, ?, 60)")) {
      s.setString(1, intentId);
      s.setString(2, EXECUTOR.value());
      s.setString(3, owner);
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        if (!"CLAIMED".equals(rows.getString(1))) {
          throw new IllegalStateException("claim: " + rows.getString(1));
        }
        return new SqlClaim(intentId, owner, rows.getLong(2));
      }
    }
  }

  /** The dispatch fence as the executor role, under the given claim (autocommit). */
  String sqlFence(Ready ready, SqlClaim claim) throws SQLException {
    try (Connection c = world.connect(DbRole.EXECUTOR)) {
      return sqlFenceIn(c, ready, claim);
    }
  }

  /** The dispatch fence in the caller's open transaction. */
  String sqlFenceIn(Connection c, Ready ready, SqlClaim claim) throws SQLException {
    ExecutionEnvelope e = ready.order().intent().envelope();
    try (PreparedStatement s =
        c.prepareStatement("select fuzegate.fence_executor_dispatch(?, ?, ?, ?, ?, ?, ?, ?)")) {
      s.setString(1, ready.order().intent().id().value());
      s.setString(2, EXECUTOR.value());
      s.setString(3, e.digest().value());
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

  /** A fence whose commit fails: the SQLSTATE of the failure. */
  String sqlFenceFails(Ready ready, SqlClaim claim) {
    try {
      sqlFence(ready, claim);
      return "FENCED";
    } catch (SQLException e) {
      return e.getSQLState();
    }
  }

  /** The executor records an outcome for a fenced intent after recovery (a late reply). */
  String sqlRecordLate(Committed c, ExecutionOutcome outcome) throws SQLException {
    ExecutionEnvelope e = c.order().intent().envelope();
    OutcomeReceipt receipt =
        new OutcomeReceipt(
            new ReceiptId("rcp-" + UUID.randomUUID()),
            c.order().intent().id(),
            e.actionId(),
            e.actionDigest(),
            e.tenant(),
            e.task(),
            e.state().taskLifecycleGeneration(),
            outcome,
            ReceiptSource.PROVIDER_RESPONSE,
            outcome == ExecutionOutcome.SUCCEEDED
                ? Optional.of(new ExternalRef("refund-late-" + UUID.randomUUID()))
                : Optional.empty(),
            Optional.empty(),
            Optional.empty(),
            Instant.now().truncatedTo(ChronoUnit.MILLIS));
    try (Connection conn = world.connect(DbRole.EXECUTOR);
        PreparedStatement s =
            conn.prepareStatement("select fuzegate.record_executor_outcome(?, ?, ?, ?, ?, ?)")) {
      s.setString(1, c.order().intent().id().value());
      s.setString(2, EXECUTOR.value());
      s.setString(3, outcome.wire());
      s.setString(4, ReceiptSource.PROVIDER_RESPONSE.wire());
      s.setString(5, receipt.id().value());
      s.setBytes(6, CanonicalJson.bytes(receipt.toJson()));
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        return rows.getString(1);
      }
    }
  }

  /**
   * TEST-ONLY: time passes for one claim. The owning role moves the lease into the past with the
   * table's triggers off for that one statement (as B2World.expireReservations does).
   */
  void expireLease(String intentId) throws SQLException {
    try (Connection owner = world.connect(DbRole.MIGRATOR)) {
      B2World.exec(owner, "alter table fuzegate.dispatch_outbox disable trigger user");
      try {
        B2World.exec(
            owner,
            "update fuzegate.dispatch_outbox set lease_expires_at = now() - interval '1 second'"
                + " where intent_id = ? and status = 'CLAIMED'",
            intentId);
      } finally {
        B2World.exec(owner, "alter table fuzegate.dispatch_outbox enable trigger user");
      }
    }
  }

  // ------------------------------------------------------------------------------ journal

  /** TEST-ONLY fault: the evidence journal refuses every append until {@link #journalUp()}. */
  void journalDown() throws SQLException {
    world.owner(
        "create trigger zz_test_journal_down before insert on fuzegate.evidence_records"
            + " for each row execute function fuzegate.forbid_mutation()");
  }

  void journalUp() throws SQLException {
    world.owner("drop trigger zz_test_journal_down on fuzegate.evidence_records");
  }

  /** The stored records of a task's evidence stream, in sequence order. */
  List<EvidenceRecord> stream(TaskContract task) throws SQLException {
    List<EvidenceRecord> records = new ArrayList<>();
    for (Map<String, Object> row :
        world.query(
            "select tenant_id, stream_kind, stream_id, seq, prev_hash, record_hash, record_type,"
                + " convert_from(body, 'UTF8') as body from fuzegate.evidence_records"
                + " where tenant_id = ? and stream_kind = 'TASK' and stream_id = ? order by seq",
            B2World.TENANT,
            task.taskId().value())) {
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

  /** The task's stream verifies from its first record to the recorded head. */
  void assertChainValid(TaskContract task) throws SQLException {
    Map<String, Object> head =
        world
            .query(
                "select head_seq, head_hash from fuzegate.evidence_streams"
                    + " where tenant_id = ? and stream_kind = 'TASK' and stream_id = ?",
                B2World.TENANT,
                task.taskId().value())
            .get(0);
    List<EvidenceRecord> records = stream(task);
    EvidenceChain.Verification verification =
        EvidenceChain.verify(
            records,
            Optional.of(
                new EvidenceChain.Head(
                    ((Number) head.get("head_seq")).longValue(), (String) head.get("head_hash"))));
    if (!(verification instanceof EvidenceChain.Valid)) {
      throw new AssertionError("evidence chain of " + task.taskId().value() + ": " + verification);
    }
  }

  /**
   * No evidence body of the task carries the given markers, the task's objective, the provider
   * credential or an amount, customer or order field.
   */
  void assertNoSensitiveEvidence(TaskContract task, List<String> markers) throws SQLException {
    List<String> forbidden = new ArrayList<>(markers);
    forbidden.add(task.objective());
    forbidden.add(world.p.executorProviderKey);
    forbidden.addAll(
        List.of("\"amount", "\"currency\"", "\"customer", "\"order_id\"", "\"objective\""));
    for (EvidenceRecord r : stream(task)) {
      for (String marker : forbidden) {
        if (r.body().contains(marker)) {
          throw new AssertionError(r.recordType() + " #" + r.seq() + " carries sensitive content");
        }
      }
    }
  }

  /** Record types of an action's evidence, in stream order. */
  List<String> evidenceTypes(String actionId) throws SQLException {
    List<String> types = new ArrayList<>();
    for (Map<String, Object> row :
        world.query(
            "select record_type from fuzegate.evidence_records where action_id = ? order by seq",
            actionId)) {
      types.add((String) row.get("record_type"));
    }
    return types;
  }

  /** Record types of a task's whole stream, in order. */
  List<String> evidenceTypesOfTask(TaskContract task) throws SQLException {
    List<String> types = new ArrayList<>();
    for (EvidenceRecord r : stream(task)) {
      types.add(r.recordType());
    }
    return types;
  }

  /** One field of the first record of a type for an action. */
  String evidenceField(String actionId, String recordType, String field) throws SQLException {
    return (String)
        world
            .query(
                "select convert_from(body, 'UTF8')::jsonb ->> ? as value"
                    + " from fuzegate.evidence_records where action_id = ? and record_type = ?"
                    + " order by seq limit 1",
                field,
                actionId,
                recordType)
            .get(0)
            .get("value");
  }

  /** The durable state of one action, for the evidence file. */
  Map<String, Object> snapshot(Ready ready) throws SQLException {
    String action = ready.prepared().actionId();
    Map<String, Object> snapshot = new LinkedHashMap<>();
    snapshot.put("action_id", action);
    snapshot.put("action_state", actionState(action));
    snapshot.put("reservation_state", world.reservationState(action));
    List<Map<String, Object>> outbox =
        world.query(
            "select status, claim_token, last_reason from fuzegate.dispatch_outbox"
                + " where action_id = ?",
            action);
    snapshot.put("outbox", outbox.isEmpty() ? "NONE" : outbox.get(0).toString());
    snapshot.put("provider_refunds", refunds(orderOf(ready)).size());
    snapshot.put("evidence", evidenceTypes(action));
    return snapshot;
  }

  static String orderOf(Ready ready) {
    return ((RefundCreateArguments) ready.prepared().action().arguments()).orderId().value();
  }

  // ------------------------------------------------------------------------------ task changes

  /** A recorded pause (event, then the state change), autocommit. */
  void pause(TaskContract task, long toGeneration) throws SQLException {
    try (Connection c = world.connect(DbRole.MIGRATOR)) {
      pauseIn(c, task, toGeneration);
    }
  }

  /** A recorded pause in the caller's open transaction. */
  void pauseIn(Connection c, TaskContract task, long toGeneration) throws SQLException {
    B2World.exec(
        c,
        "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
            + " contract_version, from_state, to_state, from_generation, to_generation,"
            + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
            + " values (?, ?, ?, (select current_contract_version from fuzegate.tasks"
            + " where task_id = ?), 'ACTIVE', 'PAUSED', ?, ?, 'AUTHORIZED_HUMAN', ?, 'P9_PAUSE',"
            + " now(), '\\x7b7d'::bytea)",
        "evt-" + UUID.randomUUID(),
        B2World.TENANT,
        task.taskId().value(),
        task.taskId().value(),
        toGeneration - 1,
        toGeneration,
        ALICE);
    B2World.exec(
        c,
        "update fuzegate.tasks set lifecycle_state = 'PAUSED', lifecycle_generation = ?"
            + " where task_id = ?",
        toGeneration,
        task.taskId().value());
  }

  /**
   * Waits until some session of this database waits for a lock (the scenario arranges that only the
   * statement under test can).
   */
  void awaitBlocked() throws SQLException, InterruptedException {
    for (int i = 0; i < 500; i++) {
      if (world.single(
              "select count(*) from pg_locks where not granted and (database is null"
                  + " or database = (select oid from pg_database where datname = current_database()))")
          > 0) {
        return;
      }
      Thread.sleep(20);
    }
    throw new AssertionError("no session is waiting for a lock");
  }

  // ------------------------------------------------------------------------------ executor

  CredentialProvider credentials(Path file) {
    return new DevelopmentFileCredentialProvider(
        file, Set.of(PAYMENTS), Clock.systemUTC(), Duration.ZERO);
  }

  RefundDispatcher dispatcher() {
    return dispatcher(
        EXECUTOR, world.p.provider.baseUrl(), credentials(credentialFile), null, Clock.systemUTC());
  }

  /**
   * A production dispatcher over the given base address with the given credential source, kill
   * liveness (null: the database kill switch) and clock; the dispatch permit is the component
   * test's own (the platform guard stays closed in every running service).
   */
  RefundDispatcher dispatcher(
      ExecutorId self,
      String baseUrl,
      CredentialProvider credentials,
      KillLiveness kill,
      Clock clock) {
    return dispatcher(self, baseUrl, Pipeline.PROVIDER_RANGE, credentials, kill, clock);
  }

  /** As above, with the private range registered for the destination. */
  RefundDispatcher dispatcher(
      ExecutorId self,
      String baseUrl,
      String registeredRange,
      CredentialProvider credentials,
      KillLiveness kill,
      Clock clock) {
    return dispatcher(
        self,
        baseUrl,
        registeredRange,
        credentials,
        kill,
        clock,
        world.dataSource(DbRole.EXECUTOR));
  }

  /** A production dispatcher over the given executor data source (a fault-injecting one). */
  RefundDispatcher dispatcher(DataSource executorData) {
    return dispatcher(
        EXECUTOR,
        world.p.provider.baseUrl(),
        Pipeline.PROVIDER_RANGE,
        credentials(credentialFile),
        null,
        Clock.systemUTC(),
        executorData);
  }

  private RefundDispatcher dispatcher(
      ExecutorId self,
      String baseUrl,
      String registeredRange,
      CredentialProvider credentials,
      KillLiveness kill,
      Clock clock,
      DataSource executor) {
    BooleanSupplier permit = () -> true;
    RefundDispatcher dispatcher =
        new RefundDispatcher(
            self,
            executor,
            kill == null ? new JdbcKillLiveness(executor) : kill,
            new GrantVerifier(trust, Duration.ofSeconds(5)),
            credentials,
            ApprovedDestination.fromBaseUrl(
                PAYMENTS, baseUrl, List.of(Cidr.parse(registeredRange)), List.of()),
            Environment.SANDBOX,
            HostResolver.SYSTEM,
            permit,
            clock);
    dispatchers.add(dispatcher);
    return dispatcher;
  }

  // ------------------------------------------------------------------------------ evidence

  /** Provider refunds for the order (the independent effect record). */
  List<Map<String, Object>> refunds(String order) {
    return world.providerRefunds(List.of(order));
  }

  /** Provider accesses (any method) to the order, as the provider logged them. */
  long accesses(String order) {
    return world.p.providerAccesses(order);
  }

  String actionState(String actionId) throws SQLException {
    return worker.currentState(actionId);
  }

  static ApprovalGrant grantPayload(B2World world, GrantId grant) throws SQLException {
    byte[] body =
        (byte[])
            world
                .query(
                    "select canonical_body from fuzegate.approval_grants where grant_id = ?",
                    grant.value())
                .get(0)
                .get("canonical_body");
    return Contracts.parseTrusted(body, ApprovalGrant.SCHEMA, ApprovalGrant::fromFields);
  }

  @Override
  public void close() throws IOException {
    leaseTicks.shutdownNow();
    dispatchers.forEach(RefundDispatcher::close);
    runtime.close();
    Files.deleteIfExists(credentialFile);
  }
}
