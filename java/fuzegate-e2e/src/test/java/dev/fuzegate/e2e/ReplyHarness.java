package dev.fuzegate.e2e;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.adapters.support.SupportReadAdapter;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.broker.action.ApprovalPort;
import dev.fuzegate.broker.action.ExecutorPort;
import dev.fuzegate.broker.action.HttpExecutorPort;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.action.ReplyTransaction;
import dev.fuzegate.broker.idempotency.JdbcIdempotencyStore;
import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.broker.policy.Authorities;
import dev.fuzegate.broker.read.AccessRecords;
import dev.fuzegate.broker.read.ExecutorClient;
import dev.fuzegate.broker.read.SupportReadService;
import dev.fuzegate.broker.release.ReleaseRecords;
import dev.fuzegate.broker.task.TaskAssignments;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.CustomerReplyArguments;
import dev.fuzegate.contracts.action.SupportReadArguments;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.CompletionConditionType;
import dev.fuzegate.contracts.model.CreationChannel;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ReplyTemplate;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.SupportField;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.contracts.task.TaskTerms;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.domain.adapter.ReplyDeclarations;
import dev.fuzegate.domain.execution.ReplyServices;
import dev.fuzegate.domain.release.CanaryDetector;
import dev.fuzegate.domain.release.Detectors;
import dev.fuzegate.domain.release.EgressLimits;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.executor.credential.CredentialProvider;
import dev.fuzegate.executor.credential.Credentials;
import dev.fuzegate.executor.credential.DevelopmentFileCredentialProvider;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundServicesGateway;
import dev.fuzegate.executor.dispatch.ReplyDispatcher;
import dev.fuzegate.executor.dispatch.ReplyServicesGateway;
import dev.fuzegate.executor.kill.JdbcKillLiveness;
import dev.fuzegate.executor.release.ReleaseGate;
import dev.fuzegate.executor.release.ReleaseStore;
import dev.fuzegate.identity.DetectorSignals;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.TrustRoot;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.supervisor.kill.TripwireMonitor;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * TEST-ONLY Phase 12 fixture: the synthetic customer-reply path wired to real components over one
 * {@link TransactionHarness} database (real PostgreSQL, the real control service over HTTP, the
 * synthetic provider as the independent oracle):
 *
 * <ul>
 *   <li>the broker's support.read pipeline (labels raised before anything is returned; reads served
 *       in process by the executor's production adapter with its reference issuer) and the broker's
 *       reply transaction, as the broker database role;
 *   <li>the executor's production reply services and reply dispatcher (its own executor identity,
 *       the reply sink registered as its own destination), as the executor database role, called in
 *       process with a broker service token of their own trust root;
 *   <li>detectors: none by default (policy NONE); tests install a policy and a deterministic,
 *       signing fixture detector, or an unreachable one;
 *   <li>the supervisor's production tripwire monitor and kill coordinator ({@link ContainmentRig});
 *   <li>the explicit test-only dispatch permit (the platform guard stays closed in every running
 *       service).
 * </ul>
 */
final class ReplyHarness implements AutoCloseable {

  static final ExecutorId REPLY_EXECUTOR = new ExecutorId("executor-replies-01");
  static final DestinationId SINK = ReplyDeclarations.DESTINATION;
  static final DestinationId SUPPORT = new DestinationId("dest-support-desk");
  static final String REPLY_ISSUER = "https://broker-replies.fuzegate.test";
  static final String DETECTOR_ISSUER = "https://detector.fuzegate.test";
  static final String PRIVACY_OFFICER = "user-privacy-officer";
  static final String PRIVACY_SUBJECT = "idp-privacy";
  static final String INITIATOR_SUBJECT = "idp-initiator";
  static final String CUSTOMER = DispatchHarness.CUSTOMER;

  final TransactionHarness t;
  final ContainmentRig rig;
  final TokenIssuer replyService;
  private final ECKey replyServiceKey;
  final TokenIssuer detectorIssuer;
  final TokenVerifier detectorVerifier;
  final CredentialProvider credentials;
  final ReleaseStore releaseStore;
  final ReleaseRecords releaseRecords;
  volatile SupportReadService reads;
  final dev.fuzegate.broker.read.SupportReads reader;
  final TripwireMonitor tripwires;
  final ReplyExecutor executor = new ReplyExecutor();
  volatile Runnable afterRead = () -> {};

  volatile ReplyDispatcher dispatcher;
  volatile ReplyServicesGateway services;
  volatile ReplyTransaction replies;

  ReplyHarness(String name) throws IOException, SQLException {
    this(name, Map.of());
  }

  /** As above, with extra control-service properties (Phase 15: the console origin). */
  ReplyHarness(String name, Map<String, String> controlExtra) throws IOException, SQLException {
    this.t = new TransactionHarness(name, controlExtra);
    this.rig = new ContainmentRig(t.h);
    this.replyServiceKey = SigningKeys.generate("svc-broker-p12");
    this.replyService = new TokenIssuer(replyServiceKey, REPLY_ISSUER);
    ECKey detectorKey = SigningKeys.generate("detector-p12-k1");
    this.detectorIssuer = new TokenIssuer(detectorKey, DETECTOR_ISSUER);
    this.detectorVerifier =
        new TokenVerifier(
            TokenProfile.detectorSignal(DETECTOR_ISSUER),
            TrustRoot.parse(SigningKeys.publicJwkSet(detectorKey)),
            DetectorSignals.CLAIMS);
    this.credentials =
        new DevelopmentFileCredentialProvider(
            t.h.credentialFile, Set.of(SINK, SUPPORT), Clock.systemUTC(), Duration.ZERO);
    DataSource executorData = t.h.world.dataSource(DbRole.EXECUTOR);
    DataSource brokerData = t.h.world.dataSource(DbRole.BROKER);
    this.releaseStore = new ReleaseStore(executorData, new SecureRandom());
    this.releaseRecords = new ReleaseRecords(brokerData);
    SupportReadAdapter adapter =
        new SupportReadAdapter(
            new ConstrainedTransport(
                ApprovedDestination.fromBaseUrl(
                    SUPPORT,
                    t.h.world.p.provider.baseUrl(),
                    List.of(Cidr.parse(Pipeline.PROVIDER_RANGE)),
                    List.of()),
                Credentials.forTransport(credentials, SUPPORT)));
    this.reader =
        envelope ->
            switch (adapter.read(envelope, releaseStore.issuer(envelope))) {
              case SupportReadAdapter.Served s -> {
                afterRead.run();
                yield new ExecutorClient.Served(s.data());
              }
              case SupportReadAdapter.NotFound n -> new ExecutorClient.NotFound();
              case SupportReadAdapter.Failed f -> new ExecutorClient.Failed(f.reason());
            };
    readDetectors(Detectors.Policy.NONE, Optional.empty());
    this.tripwires = new TripwireMonitor(rig.store, rig.coordinator);
    registry();
    executorDetectors(Detectors.Policy.NONE, Optional.empty());
    brokerDetectors(Detectors.Policy.NONE, Optional.empty());
  }

  // ------------------------------------------------------------------------------ wiring

  /** The same buffered read path with explicitly configured fixture detector requirements. */
  void readDetectors(Detectors.Policy policy, Optional<Detectors.Port> port) {
    DataSource brokerData = t.h.world.dataSource(DbRole.BROKER);
    JdbcTemplate jdbc = new JdbcTemplate(brokerData);
    this.reads =
        new SupportReadService(
            new TaskAssignments(jdbc),
            new Authorities(jdbc),
            t.h.runtime.decisions(),
            reader,
            new AccessRecords(jdbc),
            releaseRecords,
            new dev.fuzegate.broker.release.AgentReleaseChecks(
                brokerData,
                t.h.runtime.decisions(),
                policy,
                port,
                this::verifySignal,
                Clock.systemUTC()),
            Clock.systemUTC());
  }

  /** Rebuilds the executor's reply path with this detector policy and port. */
  void executorDetectors(Detectors.Policy policy, Optional<Detectors.Port> port) {
    if (dispatcher != null) {
      dispatcher.close();
    }
    DataSource executorData = t.h.world.dataSource(DbRole.EXECUTOR);
    this.dispatcher =
        new ReplyDispatcher(
            REPLY_EXECUTOR,
            executorData,
            new JdbcKillLiveness(executorData),
            new GrantVerifier(t.h.trust, Duration.ofSeconds(5)),
            credentials,
            ApprovedDestination.fromBaseUrl(
                SINK,
                t.h.world.p.provider.baseUrl(),
                List.of(Cidr.parse(Pipeline.PROVIDER_RANGE)),
                List.of()),
            Environment.SANDBOX,
            HostResolver.SYSTEM,
            new ReleaseGate(releaseStore, policy, port, this::verifySignal, Clock.systemUTC()),
            () -> true,
            Clock.systemUTC());
    this.services =
        ReplyServicesGateway.of(
            new TokenVerifier(
                TokenProfile.executorService(REPLY_ISSUER),
                TrustRoot.parse(SigningKeys.publicJwkSet(replyServiceKey)),
                ServiceTokens.CLAIMS),
            new ReplayGuard(10_000, TokenProfile.DEFAULT_CLOCK_SKEW),
            dispatcher,
            executorData,
            Clock.systemUTC());
  }

  /** Rebuilds the broker's reply transaction with this detector policy and port. */
  void brokerDetectors(Detectors.Policy policy, Optional<Detectors.Port> port) {
    DataSource broker = t.h.world.dataSource(DbRole.BROKER);
    JdbcTemplate jdbc = new JdbcTemplate(broker);
    this.replies =
        new ReplyTransaction(
            new TaskAssignments(jdbc),
            new Authorities(jdbc),
            t.h.runtime.decisions(),
            new JdbcIdempotencyStore(broker, new SecureRandom()),
            t.ledger,
            new IntentCommitter(broker),
            t.store,
            executor,
            new ApprovalPort.Http(t.control.service.baseUrl(), t.brokerService, Clock.systemUTC()),
            new GrantVerifier(t.h.trust, Duration.ofSeconds(5)),
            releaseRecords,
            policy,
            port,
            this::verifySignal,
            REPLY_EXECUTOR,
            () -> true,
            Clock.systemUTC());
  }

  /** The release path's signal verification: the pinned fixture detector key only. */
  Detectors.Signal verifySignal(String token, Instant now) {
    DetectorSignals.Claims c = DetectorSignals.verify(detectorVerifier, token, now);
    return Detectors.signal(
        c.detector(),
        c.version(),
        c.kind(),
        c.subject(),
        c.level(),
        c.reason(),
        c.confidence(),
        c.issuedAt(),
        c.expiresAt());
  }

  /** A deterministic fixture detector that signs {@code level} for every subject it is asked. */
  Detectors.Port detector(Detectors.Level level, String reason) {
    return (kind, subject) ->
        DetectorSignals.issue(
            detectorIssuer,
            "fixture-" + kind.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-'),
            "v1",
            kind.name(),
            subject.digest().value(),
            level.name(),
            reason,
            900,
            Instant.now());
  }

  /** A detector that is down. */
  static Detectors.Port unreachable() {
    return (kind, subject) -> {
      throw new Detectors.DetectorUnavailableException("TIMEOUT");
    };
  }

  /** The executor's reply services and dispatcher in process; refunds go to the refund harness. */
  final class ReplyExecutor implements ExecutorPort {
    final AtomicReference<DispatchResult> last = new AtomicReference<>();

    /** When set, dispatch requests do not reach the executor (the intent stays committed). */
    volatile boolean dispatchDown;

    @Override
    public Resolution resolve(dev.fuzegate.domain.execution.RefundServices.ResolutionRequest r) {
      return t.executor.resolve(r);
    }

    @Override
    public Lookup lookup(dev.fuzegate.domain.execution.RefundServices.LookupRequest r) {
      return t.executor.lookup(r);
    }

    @Override
    public ReplyResolution resolveReply(ReplyServices.ResolutionRequest request) {
      byte[] body = request.bytes();
      RefundServicesGateway.Answer answer =
          services.resolve(ServiceTokens.issue(replyService, body, Instant.now()), body);
      return HttpExecutorPort.replyResolution(answer.status(), answer.body());
    }

    @Override
    public ReplyLookup lookupReply(ReplyServices.LookupRequest request) {
      byte[] body = request.bytes();
      RefundServicesGateway.Answer answer =
          services.lookup(ServiceTokens.issue(replyService, body, Instant.now()), body);
      return HttpExecutorPort.replyLookup(answer.status(), answer.body());
    }

    @Override
    public Dispatch dispatch(DispatchOrder order) {
      if (order.action().operation() != Operation.CUSTOMER_REPLY) {
        return t.executor.dispatch(order);
      }
      if (dispatchDown) {
        return new Unavailable("EXECUTOR_UNAVAILABLE");
      }
      DispatchResult result = dispatcher.dispatch(order);
      last.set(result);
      return result instanceof DispatchResult.Refused refused
          ? new Answered(409, refused.reason().name())
          : new Answered(200, "DISPATCHED");
    }
  }

  // ------------------------------------------------------------------------------ registry

  private void registry() throws SQLException {
    String tenant = B2World.TENANT;
    for (String operation : List.of("customer.reply", "support.read")) {
      t.h.world.owner(
          "insert into fuzegate.principal_operation_grants (tenant_id, principal_id, operation)"
              + " values (?, ?, ?) on conflict do nothing",
          tenant,
          TaskFixture.INITIATOR.value(),
          operation);
      t.h.world.owner(
          "insert into fuzegate.workload_operation_grants (tenant_id, workload_id, operation)"
              + " values (?, 'wl-support-agent', ?) on conflict do nothing",
          tenant,
          operation);
    }
    // Alice approves replies (privileged tier: role and MFA); the initiator can confirm (user
    // tier).
    t.h.world.owner(
        "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
            + " values (?, ?, 'ACTION_APPROVER', 'customer.reply') on conflict do nothing",
        tenant,
        DispatchHarness.ALICE);
    t.h.world.owner(
        "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
            + " values (?, ?, ?, ?, 'ACTIVE') on conflict do nothing",
        t.control.idp.issuer(),
        INITIATOR_SUBJECT,
        tenant,
        TaskFixture.INITIATOR.value());
    // A privacy officer who may declassify (and nothing else).
    t.h.world.owner(
        "insert into fuzegate.principals (tenant_id, principal_id, status)"
            + " values (?, ?, 'ACTIVE') on conflict do nothing",
        tenant,
        PRIVACY_OFFICER);
    t.h.world.owner(
        "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
            + " values (?, ?, ?, ?, 'ACTIVE') on conflict do nothing",
        t.control.idp.issuer(),
        PRIVACY_SUBJECT,
        tenant,
        PRIVACY_OFFICER);
    t.h.world.owner(
        "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
            + " values (?, ?, 'DATA_DECLASSIFIER', '-') on conflict do nothing",
        tenant,
        PRIVACY_OFFICER);
    egressLimits(EgressLimits.PILOT);
  }

  /** Installs (or replaces) the tenant's egress limits (owner). */
  void egressLimits(EgressLimits l) throws SQLException {
    t.h.world.owner(
        "insert into fuzegate.egress_limits (tenant_id, run_bytes, run_releases,"
            + " run_sensitive_bytes, task_bytes, recipient_bytes_hour, recipient_bytes_day,"
            + " recipient_bytes_30_days, recipient_releases_day, tenant_bytes_day,"
            + " tenant_bytes_30_days) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            + " on conflict (tenant_id) do update set run_bytes = excluded.run_bytes,"
            + " run_releases = excluded.run_releases,"
            + " run_sensitive_bytes = excluded.run_sensitive_bytes,"
            + " task_bytes = excluded.task_bytes,"
            + " recipient_bytes_hour = excluded.recipient_bytes_hour,"
            + " recipient_bytes_day = excluded.recipient_bytes_day,"
            + " recipient_bytes_30_days = excluded.recipient_bytes_30_days,"
            + " recipient_releases_day = excluded.recipient_releases_day,"
            + " tenant_bytes_day = excluded.tenant_bytes_day,"
            + " tenant_bytes_30_days = excluded.tenant_bytes_30_days",
        B2World.TENANT,
        l.runBytes(),
        l.runReleases(),
        l.runSensitiveBytes(),
        l.taskBytes(),
        l.recipientBytesHour(),
        l.recipientBytesDay(),
        l.recipientBytes30Days(),
        l.recipientReleasesDay(),
        l.tenantBytesDay(),
        l.tenantBytes30Days());
  }

  /** A tenant canary registered in FuzeGate (owner) and returned for planting in provider data. */
  CanaryDetector.Canary canary() throws SQLException {
    String marker = CanaryDetector.newMarker(new SecureRandom());
    String id = "can-" + UUID.randomUUID().toString().substring(0, 8);
    t.h.world.owner(
        "insert into fuzegate.release_canaries (canary_id, tenant_id, marker, placement, status)"
            + " values (?, ?, ?, 'TICKET_MESSAGE', 'ACTIVE')",
        id,
        B2World.TENANT,
        marker);
    return new CanaryDetector.Canary(id, new TenantId(B2World.TENANT), marker);
  }

  // ------------------------------------------------------------------------------ provider data

  Connection provider() throws SQLException {
    return DriverManager.getConnection(
        t.h.world.p.db.jdbcUrl(PostgresFixture.PROVIDER_DATABASE),
        PostgresFixture.PROVIDER_ROLE,
        t.h.world.p.db.providerPassword());
  }

  /** New synthetic orders of {@code customer}. */
  List<String> orders(String customer, int count) throws SQLException {
    return t.h.world.orders(count, 5_000, customer);
  }

  /** A new synthetic ticket of {@code customer} about {@code order}, with these messages. */
  String ticket(String customer, String order, String... messages) throws SQLException {
    String ticket = "ticket-p12-" + UUID.randomUUID().toString().substring(0, 8);
    try (Connection c = provider()) {
      B2World.exec(
          c,
          "insert into provider.customers (tenant_id, customer_id, display_name)"
              + " values (?, ?, 'Synthetic customer') on conflict do nothing",
          B2World.TENANT,
          customer);
      B2World.exec(
          c,
          "insert into provider.tickets (tenant_id, ticket_id, customer_id, order_id, summary,"
              + " messages) values (?, ?, ?, ?, 'Synthetic ticket', ?)",
          B2World.TENANT,
          ticket,
          customer,
          order,
          c.createArrayOf("text", messages));
    }
    return ticket;
  }

  /** Sets a provider customer's display name (untrusted protected-system content). */
  void displayName(String customer, String name) throws SQLException {
    try (Connection c = provider()) {
      B2World.exec(
          c,
          "update provider.customers set display_name = ? where tenant_id = ? and customer_id = ?",
          name,
          B2World.TENANT,
          customer);
    }
  }

  /** The sink's own record of delivered replies for a ticket (the independent effect record). */
  List<Map<String, Object>> delivered(String ticket) throws SQLException {
    return providerRows(
        "select reply_id, customer_id, channel, address, body, bytes from provider.replies"
            + " where tenant_id = ? and ticket_id = ?",
        B2World.TENANT,
        ticket);
  }

  /**
   * Every request that reached the sink's reply endpoint for this ticket, as the sink logged it.
   */
  long sinkRequests(String ticket) throws SQLException {
    return providerRows(
            "select seq from provider.access_log where tenant_id = ? and resource_kind = 'REPLY'"
                + " and resource_id = ? and method = 'POST'",
            B2World.TENANT,
            ticket)
        .size();
  }

  List<Map<String, Object>> providerRows(String sql, Object... args) throws SQLException {
    try (Connection c = provider();
        var s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      try (var r = s.executeQuery()) {
        List<Map<String, Object>> out = new java.util.ArrayList<>();
        int n = r.getMetaData().getColumnCount();
        while (r.next()) {
          Map<String, Object> row = new TreeMap<>();
          for (int i = 1; i <= n; i++) {
            row.put(r.getMetaData().getColumnLabel(i), r.getObject(i));
          }
          out.add(row);
        }
        return out;
      }
    }
  }

  // ------------------------------------------------------------------------------ tasks

  /**
   * An ACTIVE task (generation 2) bound to {@code run}: reads and replies for the harness
   * customer's {@code ticket} and {@code orders} in SANDBOX, reaching the customer channel with
   * customer data and support content (and payment data only for declassified values).
   */
  TaskContract task(String run, String ticket, List<String> orders) throws SQLException {
    return task(run, ticket, orders, CUSTOMER);
  }

  /** The same, for {@code customer}'s ticket and orders. */
  TaskContract task(String run, String ticket, List<String> orders, String customer)
      throws SQLException {
    TaskId id = new TaskId("task-p12-" + UUID.randomUUID());
    List<ResourceScope> resources = new java.util.ArrayList<>();
    resources.add(ResourceScope.exact(ResourceKind.CUSTOMER, customer));
    resources.add(ResourceScope.exact(ResourceKind.TICKET, ticket));
    orders.forEach(o -> resources.add(ResourceScope.exact(ResourceKind.ORDER, o)));
    Instant from = Instant.now().minusSeconds(3_600).truncatedTo(ChronoUnit.MILLIS);
    TaskContract contract =
        new TaskContract(
            id,
            1,
            new TenantId(B2World.TENANT),
            TaskFixture.INITIATOR,
            List.of(new WorkloadBinding(new WorkloadId("wl-support-agent"), Optional.empty())),
            new TaskLineage(Optional.empty(), id),
            Environment.SANDBOX,
            "Answer the customer's question about their order.",
            List.of(Operation.SUPPORT_READ, Operation.CUSTOMER_REPLY),
            List.of(),
            resources,
            new DestinationRules(
                List.of(DestinationClass.CUSTOMER_CHANNEL, DestinationClass.SUPPORT_SYSTEM),
                List.of(
                    new DestinationRules.DataClassRule(
                        DataClass.CUSTOMER_PII,
                        List.of(
                            DestinationClass.CUSTOMER_CHANNEL, DestinationClass.SUPPORT_SYSTEM)),
                    new DestinationRules.DataClassRule(
                        DataClass.SUPPORT_CONTENT,
                        List.of(
                            DestinationClass.CUSTOMER_CHANNEL, DestinationClass.SUPPORT_SYSTEM)),
                    new DestinationRules.DataClassRule(
                        DataClass.PAYMENT, List.of(DestinationClass.CUSTOMER_CHANNEL)))),
            TaskFixture.ceilings(20_000, 10_000, 10),
            List.of(
                new TaskTerms.ApprovalObligation(
                    Operation.CUSTOMER_REPLY,
                    ObligationType.EXACT_ACTION_APPROVAL,
                    ApprovalTier.USER_CONFIRMATION,
                    Optional.empty())),
            new TaskTerms.ValidityWindow(from, from.plus(Duration.ofDays(2))),
            List.of(
                new TaskTerms.CompletionCondition(
                    CompletionConditionType.HUMAN_CONFIRMATION, Optional.empty())),
            new TaskTerms.Provenance(
                DispatchHarness.TEMPLATE.id(),
                DispatchHarness.TEMPLATE.version(),
                DispatchHarness.TEMPLATE.digest(),
                TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, "user-author-01"),
                CreationChannel.AUTHORIZED_HUMAN,
                from));
    t.h.world.owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, 1, ?, ?, ?, 'SANDBOX', ?)",
        id.value(),
        B2World.TENANT,
        contract.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        dev.fuzegate.contracts.json.CanonicalJson.bytes(contract.toJson()));
    t.h.world.owner(
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        id.value(),
        B2World.TENANT,
        id.value());
    t.h.event(id, null, "DRAFT", 1);
    t.h.world.owner(
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
            + " where task_id = ?",
        id.value());
    t.h.event(id, "DRAFT", "ACTIVE", 2);
    t.h.run(run);
    t.h.bind(id, run);
    return contract;
  }

  // ------------------------------------------------------------------------------ agent calls

  static AuthenticatedRun run(String run) {
    return TransactionHarness.run(run);
  }

  /** The agent reads a ticket through the broker (labels raised, references issued). */
  SupportReadService.Answer read(String run, String ticket, SupportField... fields) {
    return reads.read(
        run(run),
        new ActionProposal(
            new RequestId("req-" + UUID.randomUUID()),
            new IdempotencyKey("idem-read-" + UUID.randomUUID()),
            Optional.empty(),
            new SupportReadArguments(
                Optional.of(new ResourceId(ticket)), Optional.empty(), List.of(fields)),
            Optional.empty()));
  }

  /** The agent reads an order through the broker. */
  SupportReadService.Answer readOrder(String run, String order, SupportField... fields) {
    return reads.read(
        run(run),
        new ActionProposal(
            new RequestId("req-" + UUID.randomUUID()),
            new IdempotencyKey("idem-read-" + UUID.randomUUID()),
            Optional.empty(),
            new SupportReadArguments(
                Optional.empty(), Optional.of(new ResourceId(order)), List.of(fields)),
            Optional.empty()));
  }

  /** A string field of a served read's result. */
  static String field(SupportReadService.Answer answer, String name) {
    var result =
        (dev.fuzegate.contracts.json.JsonObject)
            answer.body().orElseThrow().get("result").orElseThrow();
    var fields = (dev.fuzegate.contracts.json.JsonObject) result.get("fields").orElseThrow();
    return ((JsonString) fields.get(name).orElseThrow()).value();
  }

  /** The agent proposes a reply. */
  RefundTransaction.Outcome reply(
      String run,
      String ticket,
      ReplyTemplate template,
      Map<String, String> slots,
      String rationale)
      throws SQLException {
    return replies.propose(
        run(run),
        new ActionProposal(
            new RequestId("req-" + UUID.randomUUID()),
            new IdempotencyKey("idem-reply-" + UUID.randomUUID()),
            Optional.empty(),
            new CustomerReplyArguments(new ResourceId(ticket), template, slots),
            Optional.ofNullable(rationale)));
  }

  /**
   * Alice approves the reply's open request over HTTP, typing the ticket id when the preview asks
   * for it (privileged approvals of an irreversible effect do).
   */
  HttpResponse<String> approve(ActionId action, String ticket) throws SQLException {
    return approveAs(t.control.alice(), action, ticket);
  }

  /** The task's initiator confirms the reply (the user-confirmation tier). */
  HttpResponse<String> confirmAsInitiator(ActionId action, String ticket) throws SQLException {
    return approveAs(t.control.idp.token(INITIATOR_SUBJECT), action, ticket);
  }

  private HttpResponse<String> approveAs(String token, ActionId action, String ticket)
      throws SQLException {
    String approvalId = t.store.latestApproval(action).orElseThrow().approvalId();
    HttpResponse<String> view = t.control.get("/control/v1/approvals/" + approvalId, token);
    if (view.statusCode() != 200) {
      return view;
    }
    var json = ControlPlane.json(view);
    String preview = ((JsonString) json.get("trusted_preview_digest").orElseThrow()).value();
    boolean typed = view.body().contains("\"typed_confirmation\":[\"TARGET\"]");
    String body =
        "{\"decision\":\"APPROVE\",\"preview_digest\":\""
            + preview
            + "\",\"confirmation\":"
            + (typed ? "{\"TARGET\":\"" + ticket + "\"}" : "{}")
            + "}";
    return t.control.post("/control/v1/approvals/" + approvalId + "/decision", token, body);
  }

  /** The approval tier of the action's open request, as the control plane stored it. */
  String approvalTier(ActionId action) throws SQLException {
    return (String)
        t.h
            .world
            .query(
                "select tier from fuzegate.approval_requests where action_id = ?"
                    + " order by created_at desc limit 1",
                action.value())
            .get(0)
            .get("tier");
  }

  /** The privacy officer declassifies a reference over HTTP. */
  HttpResponse<String> declassify(String reference) {
    return t.control.post(
        "/control/v1/declassifications",
        t.control.idp.token(PRIVACY_SUBJECT),
        "{\"reference_id\":\""
            + reference
            + "\",\"reason\":\"CUSTOMER_REQUESTED\","
            + "\"ttl_seconds\":3600}");
  }

  /** Continues the reply after approval: fresh checks, reservation, commit, executor. */
  RefundTransaction.Step advance(ActionId action) throws SQLException {
    return replies.advance(action);
  }

  String state(ActionId action) throws SQLException {
    return t.state(action);
  }

  String reason(ActionId action) throws SQLException {
    return (String)
        t.h
            .world
            .query(
                "select reason_code from fuzegate.action_state_history where action_id = ?"
                    + " order by seq desc limit 1",
                action.value())
            .get(0)
            .get("reason_code");
  }

  List<Map<String, Object>> label(String run) throws SQLException {
    return t.h.world.query(
        "select data_classes::text as classes, subjects::text as subjects, revision"
            + " from fuzegate.run_labels where run_id = ?",
        run);
  }

  List<Map<String, Object>> tripwiresFor(String run) throws SQLException {
    return t.h.world.query(
        "select tripwire_id, match, stage, handled_outcome, kill_id"
            + " from fuzegate.release_tripwires where run_id = ?",
        run);
  }

  String runStatus(String run) throws SQLException {
    return (String)
        t.h
            .world
            .query("select status from fuzegate.runs where run_id = ?", run)
            .get(0)
            .get("status");
  }

  @Override
  public void close() throws IOException {
    dispatcher.close();
    rig.close();
    t.close();
  }
}
