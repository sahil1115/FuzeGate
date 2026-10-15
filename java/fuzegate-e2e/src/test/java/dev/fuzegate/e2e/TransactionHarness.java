package dev.fuzegate.e2e;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.broker.action.ActionStatuses;
import dev.fuzegate.broker.action.ActionStore;
import dev.fuzegate.broker.action.ApprovalPort;
import dev.fuzegate.broker.action.BrokerWorkers;
import dev.fuzegate.broker.action.ExecutorPort;
import dev.fuzegate.broker.action.HttpExecutorPort;
import dev.fuzegate.broker.action.Reconciler;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.action.Settlement;
import dev.fuzegate.broker.action.StaleAuthoritySweeper;
import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.broker.idempotency.JdbcIdempotencyStore;
import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.broker.policy.Authorities;
import dev.fuzegate.broker.task.TaskAssignments;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.control.task.TaskAdministration;
import dev.fuzegate.domain.approval.Amounts;
import dev.fuzegate.domain.approval.ApprovalRules;
import dev.fuzegate.domain.execution.RefundServices;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.domain.task.admin.TaskImpact;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import dev.fuzegate.executor.dispatch.RefundServicesGateway;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.TrustRoot;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.testing.DbRole;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * TEST-ONLY Phase 10 fixture: the broker's refund transaction wired to real services, in one
 * synthetic tenant, over one {@link DispatchHarness} database.
 *
 * <ul>
 *   <li>the broker's transaction, settlement, reconciler, stale-authority sweeper and status reads
 *       as the broker database role, with the real Cedar decision point;
 *   <li>the real control service over HTTP (approval requests through its internal route, approved
 *       by Alice with a development-IdP token; simulated MFA only);
 *   <li>the executor's real refund services (resolution and lookup) and dispatcher in process, as
 *       the executor database role, against the disposable synthetic provider (or a fault proxy);
 *   <li>the explicit test-only kill-state fixture: the tenant's kill switch row, LIVE at generation
 *       0, which {@link #halt} moves. Phase 11's independent kill path does not exist, so the
 *       platform guard stays closed in every running service and this fixture's permit is the
 *       component test's own.
 * </ul>
 */
final class TransactionHarness implements AutoCloseable {

  static final String BROKER_ISSUER = "https://broker-service.fuzegate.test";

  final DispatchHarness h;
  final ControlPlane control;
  final TokenIssuer brokerService;
  final RefundServicesGateway services;
  final InProcessExecutor executor;
  final ActionStore store;
  final JdbcBudgetLedger ledger;
  final RefundTransaction transaction;
  final Settlement settlement;
  final Reconciler reconciler;
  final StaleAuthoritySweeper stale;
  final BrokerWorkers workers;
  final ActionStatuses statuses;
  final ShiftedClock reconcilerClock = new ShiftedClock();
  volatile Settlement.ReleaseCheck releaseCheck = Settlement.ReleaseCheck.NONE;
  volatile Settlement.ReleaseCheck currentRelease;
  private final Path dir;

  TransactionHarness(String name) throws IOException, SQLException {
    this(name, Map.of());
  }

  /**
   * As above, with extra control-service properties (Phase 15: the console origin, so the
   * demonstration's human decisions go through the Phase 13 console session gateway).
   */
  TransactionHarness(String name, Map<String, String> controlExtra)
      throws IOException, SQLException {
    this.h = new DispatchHarness(name, true);
    this.dir = Files.createTempDirectory("fuzegate-p10");
    ECKey key = SigningKeys.generate("svc-broker-p10");
    this.brokerService = new TokenIssuer(key, BROKER_ISSUER);
    Path trust = dir.resolve("broker-service.jwks.json");
    Files.writeString(trust, SigningKeys.publicJwkSet(key));
    Map<String, String> controlProperties = new java.util.HashMap<>(controlExtra);
    controlProperties.put("fuzegate.control.broker-service-issuer", BROKER_ISSUER);
    controlProperties.put("fuzegate.control.broker-service-trust-root-file", trust.toString());
    this.control = new ControlPlane(h, controlProperties);
    DataSource executorData = h.world.dataSource(DbRole.EXECUTOR);
    this.services =
        RefundServicesGateway.forDestination(
            new TokenVerifier(
                TokenProfile.executorService(BROKER_ISSUER),
                TrustRoot.parse(SigningKeys.publicJwkSet(key)),
                ServiceTokens.CLAIMS),
            new ReplayGuard(10_000, TokenProfile.DEFAULT_CLOCK_SKEW),
            ApprovedDestination.fromBaseUrl(
                DispatchHarness.PAYMENTS,
                h.world.p.provider.baseUrl(),
                List.of(Cidr.parse(Pipeline.PROVIDER_RANGE)),
                List.of()),
            h.credentials(h.credentialFile),
            HostResolver.SYSTEM,
            executorData,
            Clock.systemUTC());
    this.executor = new InProcessExecutor(h.dispatcher());

    DataSource broker = h.world.dataSource(DbRole.BROKER);
    JdbcTemplate jdbc = new JdbcTemplate(broker);
    TaskAssignments tasks = new TaskAssignments(jdbc);
    this.store = new ActionStore(broker);
    this.ledger = new JdbcBudgetLedger(broker);
    Clock clock = Clock.systemUTC();
    this.currentRelease =
        new dev.fuzegate.broker.release.AgentReleaseChecks(broker, h.runtime.decisions(), clock);
    this.transaction =
        new RefundTransaction(
            tasks,
            new Authorities(jdbc),
            h.runtime.decisions(),
            new JdbcIdempotencyStore(broker, new SecureRandom()),
            ledger,
            new IntentCommitter(broker),
            store,
            executor,
            new ApprovalPort.Http(control.service.baseUrl(), brokerService, clock),
            new GrantVerifier(h.trust, Duration.ofSeconds(5)),
            DispatchHarness.EXECUTOR,
            () -> true,
            clock);
    this.settlement = new Settlement(broker, ledger, store, this::checkRelease);
    this.reconciler =
        new Reconciler(broker, new DispatchRecovery(broker), executor, store, reconcilerClock);
    this.stale = new StaleAuthoritySweeper(broker, store, tasks, ledger, clock);
    this.workers = new BrokerWorkers(transaction, stale, reconciler, settlement, store, () -> true);
    this.statuses = new ActionStatuses(broker, this::checkRelease);
  }

  private Optional<String> checkRelease(
      ActionId action, dev.fuzegate.contracts.action.RefundResult result) throws Exception {
    Optional<String> current = currentRelease.withhold(action, result);
    return current.isPresent() ? current : releaseCheck.withhold(action, result);
  }

  // ------------------------------------------------------------------------------ fixtures

  /** An ACTIVE task (generation 2) over new synthetic orders of the harness customer. */
  TaskContract task(List<String> orders) throws SQLException {
    return h.task(orders);
  }

  /** An ACTIVE task within the template's ceilings, ending {@code remaining} from now. */
  TaskContract task(List<String> orders, Duration remaining, boolean refundCompletion)
      throws SQLException {
    return h.task(orders, remaining, refundCompletion);
  }

  List<String> orders(int count, long totalMinor) throws SQLException {
    return h.world.orders(count, totalMinor, DispatchHarness.CUSTOMER);
  }

  /** The harness run as the broker's authenticator would establish it. */
  static AuthenticatedRun run() {
    return run(DispatchHarness.RUN);
  }

  static AuthenticatedRun run(String run) {
    return new AuthenticatedRun(
        new TenantId(B2World.TENANT),
        new WorkloadId("wl-support-agent"),
        new RunId(run),
        TaskFixture.INITIATOR,
        Environment.SANDBOX);
  }

  static ActionProposal proposal(String order, long minor, String key) {
    return new ActionProposal(
        new RequestId("req-" + UUID.randomUUID()),
        new IdempotencyKey(key),
        Optional.empty(),
        RefundWorker.refund(order, minor),
        Optional.of("Customer reports a damaged item."));
  }

  /** The agent proposes a refund of {@code order} under a fresh idempotency key. */
  RefundTransaction.Outcome propose(String order, long minor) throws SQLException {
    return transaction.propose(run(), proposal(order, minor, "idem-" + UUID.randomUUID()));
  }

  /** Alice approves the action's open request over HTTP, confirming exactly what she saw. */
  HttpResponse<String> approve(ActionId action) throws SQLException {
    String approvalId = store.latestApproval(action).orElseThrow().approvalId();
    RefundCreateArguments args =
        (RefundCreateArguments) store.resolvedAction(action).orElseThrow().arguments();
    String token = control.alice();
    HttpResponse<String> view = control.get("/control/v1/approvals/" + approvalId, token);
    if (view.statusCode() != 200) {
      return view;
    }
    String preview =
        ((JsonString) ControlPlane.json(view).get("trusted_preview_digest").orElseThrow()).value();
    String body =
        "{\"decision\":\"APPROVE\",\"preview_digest\":\""
            + preview
            + "\",\"confirmation\":{\"TARGET\":\""
            + args.orderId().value()
            + "\",\"AMOUNT\":\""
            + Amounts.display(args.amount())
            + "\"}}";
    return control.post("/control/v1/approvals/" + approvalId + "/decision", token, body);
  }

  String state(ActionId action) throws SQLException {
    return h.actionState(action.value());
  }

  String reservation(ActionId action) throws SQLException {
    List<Map<String, Object>> rows =
        h.world.query(
            "select state from fuzegate.reservations where action_id = ?", action.value());
    return rows.isEmpty() ? "NONE" : (String) rows.get(0).get("state");
  }

  long outboxEntries(ActionId action) throws SQLException {
    return h.outboxCount(action.value());
  }

  Optional<ActionStatusView> status(ActionId action) throws SQLException {
    return statuses.status(run(), action);
  }

  /** The provider's own refund rows for an order (the independent effect record). */
  List<Map<String, Object>> providerRefunds(String order) {
    return h.refunds(order);
  }

  /** The explicit test-only kill-state fixture: halt the tenant (generation + 1). */
  void halt() throws SQLException {
    h.world.owner(
        "update fuzegate.kill_switches set generation = generation + 1, state = 'HALTED',"
            + " reason_code = 'P10_TEST_HALT', updated_at = now() where tenant_id = ?",
        B2World.TENANT);
  }

  /** Marks an order for asynchronous settlement at the provider (its own database). */
  void asyncSettlement(String order) throws SQLException {
    try (var c =
            java.sql.DriverManager.getConnection(
                h.world.p.db.jdbcUrl(dev.fuzegate.testing.PostgresFixture.PROVIDER_DATABASE),
                dev.fuzegate.testing.PostgresFixture.PROVIDER_ROLE,
                h.world.p.db.providerPassword());
        var s =
            c.prepareStatement(
                "update provider.orders set settlement = 'ASYNC' where order_id = ?")) {
      s.setString(1, order);
      s.executeUpdate();
    }
  }

  // ------------------------------------------------------------------------------ executor

  /**
   * The executor's real refund services and dispatcher, called in process with the broker's service
   * tokens (strictly parsed bodies both ways). Test hooks make it unreachable.
   */
  final class InProcessExecutor implements ExecutorPort {
    volatile RefundDispatcher dispatcher;
    volatile boolean down;
    volatile boolean dispatchDown;

    /**
     * Local demo slice 2 (LUW-D6b): until this instant, reconciliation LOOKUPS only answer
     * unavailable, as for an unreachable executor; resolution and dispatch are unaffected, and so
     * are the provider's own records. It expires by itself. Default: no outage.
     */
    volatile Instant lookupUnavailableUntil = Instant.MIN;

    final AtomicInteger lookupOutageRefusals = new AtomicInteger();

    /** Runs before each resolution with its 1-based number (a hook for interleavings). */
    volatile java.util.function.IntConsumer beforeResolve = n -> {};

    final AtomicInteger resolutions = new AtomicInteger();
    final AtomicInteger lookups = new AtomicInteger();
    final AtomicInteger dispatches = new AtomicInteger();
    final AtomicReference<DispatchResult> last = new AtomicReference<>();

    InProcessExecutor(RefundDispatcher dispatcher) {
      this.dispatcher = dispatcher;
    }

    @Override
    public Resolution resolve(RefundServices.ResolutionRequest request) {
      beforeResolve.accept(resolutions.incrementAndGet());
      if (down) {
        return new Unavailable("EXECUTOR_UNAVAILABLE");
      }
      byte[] body = request.bytes();
      RefundServicesGateway.Answer answer =
          services.resolve(ServiceTokens.issue(brokerService, body, Instant.now()), body);
      return HttpExecutorPort.resolution(answer.status(), answer.body());
    }

    @Override
    public Lookup lookup(RefundServices.LookupRequest request) {
      if (down) {
        return new Unavailable("EXECUTOR_UNAVAILABLE");
      }
      if (Instant.now().isBefore(lookupUnavailableUntil)) {
        lookupOutageRefusals.incrementAndGet();
        return new Unavailable("LOOKUP_OUTAGE_TEST_ONLY");
      }
      lookups.incrementAndGet();
      byte[] body = request.bytes();
      RefundServicesGateway.Answer answer =
          services.lookup(ServiceTokens.issue(brokerService, body, Instant.now()), body);
      return HttpExecutorPort.lookup(answer.status(), answer.body());
    }

    @Override
    public Dispatch dispatch(DispatchOrder order) {
      if (down || dispatchDown) {
        return new Unavailable("EXECUTOR_UNAVAILABLE");
      }
      dispatches.incrementAndGet();
      DispatchResult result = dispatcher.dispatch(order);
      last.set(result);
      return result instanceof DispatchResult.Refused refused
          ? new Answered(409, refused.reason().name())
          : new Answered(200, "DISPATCHED");
    }
  }

  /** A clock the reconciler reads, moved forward by tests (absence windows, job deadlines). */
  static final class ShiftedClock extends Clock {
    final AtomicReference<Duration> offset = new AtomicReference<>(Duration.ZERO);

    void advance(Duration by) {
      offset.updateAndGet(d -> d.plus(by));
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return Instant.now().plus(offset.get());
    }
  }

  // ------------------------------------------------------------------------------ control

  /** The control plane's task administration, in process as the control database role. */
  TaskAdministration admin() {
    return new TaskAdministration(
        new Transactions(h.world.dataSource(DbRole.CONTROL)),
        new TaskAdministration.Settings(Duration.ZERO));
  }

  /** Alice may also activate and resume tasks (and holds the refund authority she hands out). */
  void aliceActivates() throws SQLException {
    h.world.owner(
        "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
            + " values (?, ?, 'TASK_ACTIVATOR', '-') on conflict do nothing",
        B2World.TENANT,
        DispatchHarness.ALICE);
    for (String operation : List.of("refund.create", "support.read")) {
      h.world.owner(
          "insert into fuzegate.principal_operation_grants (tenant_id, principal_id, operation)"
              + " values (?, ?, ?) on conflict do nothing",
          B2World.TENANT,
          DispatchHarness.ALICE,
          operation);
    }
  }

  /** Pauses the task as Alice (an authorized human); voids unclaimed approvals and grants. */
  void pause(TaskContract task) {
    admin()
        .transition(
            DispatchHarness.alice(), task.taskId().value(), TaskLifecycleState.PAUSED, "P10_PAUSE");
  }

  /** Alice's resumption review (fresh validation, next generation). */
  String resume(TaskContract task) {
    TaskAdministration admin = admin();
    TaskImpact impact = admin.impact(DispatchHarness.alice(), task.taskId().value());
    return admin
        .reviewActivation(
            DispatchHarness.alice(),
            task.taskId().value(),
            impact.digest(),
            impact.confirmationValues(),
            ApprovalRules.Decision.APPROVE)
        .status();
  }

  /** A registered trusted workflow of the harness template. */
  TaskAdministration.WorkflowCaller workflow() throws SQLException {
    h.world.owner(
        "insert into fuzegate.trusted_workflows (tenant_id, workflow_id, template_id,"
            + " template_version, status) values (?, 'wf-p10', ?, ?, 'ACTIVE')"
            + " on conflict do nothing",
        B2World.TENANT,
        DispatchHarness.TEMPLATE.id().value(),
        DispatchHarness.TEMPLATE.version());
    return new TaskAdministration.WorkflowCaller(new TenantId(B2World.TENANT), "wf-p10");
  }

  Map<String, Object> taskStatus(TaskContract task) throws SQLException {
    return h.world
        .query(
            "select * from fuzegate.task_execution_status where task_id = ?", task.taskId().value())
        .get(0);
  }

  @Override
  public void close() throws IOException {
    control.close();
    h.close();
    try (var files = Files.list(dir)) {
      for (Path f : files.toList()) {
        Files.deleteIfExists(f);
      }
    }
    Files.deleteIfExists(dir);
  }
}
