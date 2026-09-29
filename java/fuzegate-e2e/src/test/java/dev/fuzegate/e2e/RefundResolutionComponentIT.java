package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.adapters.payments.RefundAdapter;
import dev.fuzegate.adapters.payments.RefundTargetResolver;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.ProtocolHeader;
import dev.fuzegate.adapters.transport.RequestPath;
import dev.fuzegate.adapters.transport.TransportResult;
import dev.fuzegate.broker.idempotency.JdbcIdempotencyStore;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.ScopeMode;
import dev.fuzegate.contracts.model.SelectorField;
import dev.fuzegate.contracts.model.SelectorMembership;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.ResourceSelector;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.adapter.AdapterSupport;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import dev.fuzegate.domain.idempotency.IdempotencyClaim;
import dev.fuzegate.domain.idempotency.IdempotencyRecord;
import dev.fuzegate.domain.idempotency.IdempotencyRetention;
import dev.fuzegate.domain.idempotency.IdempotencyScope;
import dev.fuzegate.domain.idempotency.SendBinding;
import dev.fuzegate.domain.idempotency.SendRejection;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.domain.resolution.Resolution;
import dev.fuzegate.domain.resolution.ResolutionRejection;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.domain.resolution.SelectorSnapshot;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * Phase 5 component test: trusted refund resolution, idempotency and provider-enforced
 * preconditions against the real synthetic provider (its own database and credential) and real
 * PostgreSQL, over the constrained transport. The provider's independent effect log is the oracle.
 * Every refund goes through {@link RefundAdapter#send}, which reads the committed idempotency
 * record of the action itself; the provider's own checks are exercised separately with raw requests
 * that bypass FuzeGate (defence in depth). Public sensitive dispatch stays disabled: the broker has
 * no refund route, and these components are driven directly (see {@code
 * SupportReadPipelineIT#refundsAndRepliesAreNotReachableThroughTheBroker}).
 */
@Tag("TASK-03")
@Tag("TINV-03")
@Tag("AT-RECON-01")
@Tag("AT-RECON-03")
@Tag("INV-08")
class RefundResolutionComponentIT {

  private static final RegisteredDestination PAYMENTS =
      new RegisteredDestination(
          new DestinationId("dest-synthetic-payments"),
          DestinationClass.PAYMENT_PROVIDER,
          Environment.SANDBOX);
  private static final IdempotencyRetention RETENTION =
      new IdempotencyRetention(Duration.ofDays(7));

  private final Pipeline p = Pipeline.shared();
  private final JdbcIdempotencyStore store =
      new JdbcIdempotencyStore(
          new DriverManagerDataSource(
              p.db.jdbcUrl(PostgresFixture.DATABASE),
              DbRole.BROKER.roleName(),
              p.db.password(DbRole.BROKER)),
          new SecureRandom());
  private final ConstrainedTransport transport =
      new ConstrainedTransport(
          ApprovedDestination.fromBaseUrl(
              PAYMENTS.id(),
              p.provider.baseUrl(),
              List.of(Cidr.parse(Pipeline.PROVIDER_RANGE)),
              List.of()),
          () -> p.executorProviderKey);
  private final RefundAdapter adapter = new RefundAdapter(transport, PAYMENTS, store);
  private final RefundTargetResolver resolver = new RefundTargetResolver(adapter);

  /** customer A's sandbox task covering exactly the given orders. */
  private static TaskContract taskFor(ResourceScope... orders) {
    TaskContract c = SampleContracts.taskContract();
    List<ResourceScope> resources =
        new java.util.ArrayList<>(List.of(ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A")));
    resources.addAll(List.of(orders));
    return new TaskContract(
        c.taskId(),
        c.contractVersion(),
        c.tenant(),
        c.initiatingPrincipal(),
        c.workloads(),
        c.lineage(),
        c.environment(),
        c.objective(),
        c.allowedOperations(),
        c.prohibitedOperations(),
        resources,
        c.destinations(),
        c.ceilings(),
        c.approvalObligations(),
        c.validity(),
        c.completionConditions(),
        c.provenance());
  }

  private static ResourceScope order(String id) {
    return ResourceScope.exact(ResourceKind.ORDER, id);
  }

  private static RefundCreateArguments refund(String order, long minor, String currency) {
    return new RefundCreateArguments(
        new ResourceId(order), new Money(minor, currency), RefundReason.DAMAGED);
  }

  private Resolution<ResolvedRefund> resolve(TaskContract task, RefundCreateArguments args) {
    return resolver.resolve(task, Environment.SANDBOX, args, List.of());
  }

  private static ResolvedRefund resolved(Resolution<ResolvedRefund> resolution) {
    assertThat(resolution).isInstanceOf(Resolution.Resolved.class);
    return ((Resolution.Resolved<ResolvedRefund>) resolution).value();
  }

  private static Resolution<ResolvedRefund> rejected(ResolutionRejection reason) {
    return Resolution.rejected(reason);
  }

  private static IdempotencyScope scope(Operation operation, IdempotencyKey key) {
    return new IdempotencyScope(
        SampleContracts.TENANT,
        SampleContracts.INITIATOR,
        SampleContracts.WORKLOAD,
        operation,
        key);
  }

  private static Digest canonical(
      RequestId requestId, IdempotencyKey key, RefundCreateArguments arguments) {
    return new ActionProposal(requestId, key, Optional.empty(), arguments, Optional.empty())
        .requestDigest();
  }

  private IdempotencyRecord claim(IdempotencyScope scope, Digest digest) {
    return switch (store.claim(
        scope, new RequestId("req-" + UUID.randomUUID()), digest, RETENTION)) {
      case IdempotencyClaim.Created c -> c.record();
      case IdempotencyClaim.Existing e -> e.record();
      case IdempotencyClaim.Conflict _ -> throw new AssertionError("conflict");
    };
  }

  /** The trusted resolved action for a proposal, with the given action id and request digest. */
  private static ResolvedAction action(
      ResolvedRefund refund,
      RefundCreateArguments proposed,
      ActionId actionId,
      RequestId requestId,
      IdempotencyKey key,
      Digest requestDigest) {
    return new ResolvedAction(
        actionId,
        requestId,
        key,
        requestDigest,
        SampleContracts.identity(),
        new TaskBindingRef(
            refund.snapshot().task(),
            refund.snapshot().contractVersion(),
            SampleContracts.ZERO_DIGEST),
        RefundAdapter.ADAPTER,
        proposed,
        refund.targets(),
        Optional.of(refund.destination()),
        List.of(Capability.SPEND_MONEY),
        List.of(DataClass.PAYMENT, DataClass.CUSTOMER_PII),
        new EffectEstimate(
            Optional.of(proposed.amount()), 1, 0, 0, Reversibility.IRREVERSIBLE, true),
        Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MILLIS));
  }

  /**
   * As the broker would: claims the caller key for the canonical proposal (committing the PROPOSED
   * action and its downstream key before any send) and returns the trusted resolved action.
   */
  private ResolvedAction propose(ResolvedRefund refund, String callerKey) {
    RequestId requestId = new RequestId("req-" + UUID.randomUUID());
    IdempotencyKey key = new IdempotencyKey(callerKey);
    Digest digest = canonical(requestId, key, refund.arguments());
    IdempotencyRecord record = claim(scope(Operation.REFUND_CREATE, key), digest);
    return action(refund, refund.arguments(), record.action(), requestId, key, digest);
  }

  private IdempotencyRecord committed(ResolvedAction action) {
    return store.committed(SendBinding.scopeOf(action)).orElseThrow().record();
  }

  private RefundAdapter.Outcome send(ResolvedRefund refund) {
    return adapter.send(propose(refund, "idem-" + UUID.randomUUID()), refund);
  }

  /**
   * A raw refund request straight to the provider, bypassing FuzeGate: only for showing that the
   * provider enforces its own preconditions. Returns the status and the provider's code.
   */
  private String rawRefund(
      String order, long minor, String payment, String version, DownstreamKey key) {
    RequestPath path =
        RequestPath.of("provider", "v1", "tenants")
            .id(SampleContracts.TENANT)
            .fixed("orders")
            .id(new ResourceId(order))
            .fixed("refunds")
            .query("customers", List.of(new ResourceId("cust-A")))
            .query("amount_minor", minor)
            .queryCurrency("currency", "USD")
            .query("payment_id", new ResourceId(payment))
            .build();
    Map<ProtocolHeader, String> headers = new EnumMap<>(ProtocolHeader.class);
    headers.put(ProtocolHeader.IDEMPOTENCY_KEY, key.value());
    headers.put(ProtocolHeader.IF_MATCH, "\"" + version + "\"");
    TransportResult result = transport.post(path, headers, 16_384);
    assertThat(result).isInstanceOf(TransportResult.Answered.class);
    TransportResult.Answered answered = (TransportResult.Answered) result;
    return answered.status() + " " + new String(answered.body(), StandardCharsets.UTF_8);
  }

  private List<Map<String, Object>> refundsFor(String order) {
    return p.providerRefunds().stream().filter(r -> order.equals(r.get("order_id"))).toList();
  }

  @Test
  @Tag("TASK-03")
  void customerBsOrderIsDeniedAndTheProviderNeverSeesIt() {
    long accessesBefore = p.providerAccesses("order-B-1");
    // Company policy would allow a 10.00 refund; customer A's task covers only order-A-1.
    assertThat(resolve(SampleContracts.taskContract(), refund("order-B-1", 1_000, "USD")))
        .isEqualTo(rejected(ResolutionRejection.TASK_SCOPE_VIOLATION));
    assertThat(p.providerAccesses("order-B-1")).isEqualTo(accessesBefore);
    assertThat(refundsFor("order-B-1")).isEmpty();
  }

  @Test
  void aValidInTenantOrderOfTheSameCustomerOutsideTheTaskIsDenied() {
    long accessesBefore = p.providerAccesses("order-A-2");
    // order-A-2 exists in tenant-acme and belongs to cust-A, but the task names only order-A-1.
    assertThat(resolve(SampleContracts.taskContract(), refund("order-A-2", 100, "USD")))
        .isEqualTo(rejected(ResolutionRejection.TASK_SCOPE_VIOLATION));
    assertThat(p.providerAccesses("order-A-2")).isEqualTo(accessesBefore);
    assertThat(refundsFor("order-A-2")).isEmpty();
  }

  @Test
  void resolvedFactsDriveOneConditionalIdempotentRefund() {
    TaskContract task = taskFor(order("order-A-6"));
    ResolvedRefund refund = resolved(resolve(task, refund("order-A-6", 1_000, "USD")));
    assertThat(refund.snapshot().payment()).isEqualTo(new ResourceId("pay-A-6"));
    assertThat(refund.snapshot().recipient()).isEqualTo(new ExternalRef("pi-card-A-0001"));
    assertThat(refund.refundableRemaining()).isEqualTo(new Money(5_000, "USD"));
    assertThat(refund.destination().id()).isEqualTo(PAYMENTS.id());

    // The idempotency record (and its downstream key) is committed before any send.
    String callerKey = "idem-" + UUID.randomUUID();
    ResolvedAction action = propose(refund, callerKey);
    IdempotencyRecord record = committed(action);
    RefundAdapter.Outcome first = adapter.send(action, refund);
    assertThat(first).isInstanceOf(RefundAdapter.Succeeded.class);
    List<Map<String, Object>> effects = refundsFor("order-A-6");
    assertThat(effects).hasSize(1);
    assertThat(effects.get(0))
        .containsEntry("payment_id", "pay-A-6")
        .containsEntry("idempotency_key", record.downstreamKey().value());

    // Duplicate: same caller key and request → the same action and downstream key; sending again
    // uses the one stored key, the provider replays and nothing new is created.
    ResolvedAction again = propose(refund, callerKey);
    assertThat(again.actionId()).isEqualTo(action.actionId());
    assertThat(committed(again)).isEqualTo(record);
    assertThat(adapter.send(again, refund)).isEqualTo(first);
    assertThat(refundsFor("order-A-6")).hasSize(1);

    // Same caller key, different material request (another amount): refused by the record...
    RefundCreateArguments otherAmount = refund("order-A-6", 1_500, "USD");
    RequestId otherRequest = new RequestId("req-" + UUID.randomUUID());
    Digest otherDigest = canonical(otherRequest, action.idempotencyKey(), otherAmount);
    assertThat(store.claim(record.scope(), otherRequest, otherDigest, RETENTION))
        .isEqualTo(new IdempotencyClaim.Conflict());
    // ...an action for that amount cannot borrow the committed record and its key...
    ResolvedRefund resolvedOther = resolved(resolve(task, otherAmount));
    ResolvedAction borrowing =
        action(
            resolvedOther,
            otherAmount,
            record.action(),
            otherRequest,
            action.idempotencyKey(),
            otherDigest);
    assertThat(adapter.send(borrowing, resolvedOther))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.REQUEST_DIGEST_MISMATCH));
    // ...and, independently, the provider refuses the same downstream key with another amount.
    assertThat(
            rawRefund(
                "order-A-6",
                1_500,
                "pay-A-6",
                resolvedOther.snapshot().orderVersion(),
                record.downstreamKey()))
        .startsWith("422 ")
        .contains("IDEMPOTENCY_KEY_REUSED");
    assertThat(refundsFor("order-A-6")).hasSize(1);
    assertThat(adapter.findByKey(new TenantId("tenant-acme"), record.downstreamKey()))
        .isInstanceOf(RefundAdapter.ReceiptFound.class);
  }

  @Test
  void aSendUsesOnlyTheCommittedRecordOfItsOwnActionAndCanonicalRequest() {
    TaskContract task = taskFor(order("order-A-2"));
    ResolvedRefund refund = resolved(resolve(task, refund("order-A-2", 400, "USD")));
    long accesses = p.providerAccesses("order-A-2");
    RequestId requestId = new RequestId("req-" + UUID.randomUUID());
    IdempotencyKey key = new IdempotencyKey("idem-" + UUID.randomUUID());
    Digest digest = canonical(requestId, key, refund.arguments());

    // Nothing committed for the action's scope: nothing is sent.
    ResolvedAction uncommitted =
        action(refund, refund.arguments(), new ActionId("act-never"), requestId, key, digest);
    assertThat(adapter.send(uncommitted, refund))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.RECORD_MISSING));

    // A record committed under the same caller key for another operation is not this scope's.
    IdempotencyRecord replyRecord = claim(scope(Operation.CUSTOMER_REPLY, key), digest);
    ResolvedAction usingReply =
        action(refund, refund.arguments(), replyRecord.action(), requestId, key, digest);
    assertThat(adapter.send(usingReply, refund))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.RECORD_MISSING));

    // Another action's committed record (another caller key) cannot be used.
    IdempotencyKey otherKey = new IdempotencyKey("idem-" + UUID.randomUUID());
    IdempotencyRecord other =
        claim(
            scope(Operation.REFUND_CREATE, otherKey),
            canonical(requestId, otherKey, refund.arguments()));
    IdempotencyRecord own = claim(scope(Operation.REFUND_CREATE, key), digest);
    assertThat(own.action()).isNotEqualTo(other.action());
    ResolvedAction usingOther =
        action(refund, refund.arguments(), other.action(), requestId, key, digest);
    assertThat(adapter.send(usingOther, refund))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.RECORD_FOR_ANOTHER_ACTION));

    // The committed record is for 4.00 on order-A-2: an action for another amount or order with
    // this caller key (and its own canonical digest) cannot use it...
    for (RefundCreateArguments changed :
        List.of(refund("order-A-2", 300, "USD"), refund("order-A-1", 400, "USD"))) {
      ResolvedAction changedAction =
          action(refund, changed, own.action(), requestId, key, canonical(requestId, key, changed));
      assertThat(adapter.send(changedAction, refund))
          .as(changed.toString())
          .isEqualTo(new RefundAdapter.Refused(SendRejection.RESOLUTION_MISMATCH));
    }
    ResolvedRefund smaller = resolved(resolve(task, refund("order-A-2", 300, "USD")));
    ResolvedAction smallerAction =
        action(
            smaller,
            smaller.arguments(),
            own.action(),
            requestId,
            key,
            canonical(requestId, key, smaller.arguments()));
    assertThat(adapter.send(smallerAction, smaller))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.REQUEST_DIGEST_MISMATCH));
    // ...nor can an action that copies the record's digest onto other arguments.
    ResolvedAction forged =
        action(smaller, smaller.arguments(), own.action(), requestId, key, digest);
    assertThat(adapter.send(forged, smaller))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.NOT_CANONICAL_REQUEST));

    // None of this reached the provider; the action's own record then drives exactly one refund.
    assertThat(p.providerAccesses("order-A-2")).isEqualTo(accesses + 1); // the re-resolution
    assertThat(refundsFor("order-A-2")).isEmpty();
    ResolvedAction ownAction =
        action(refund, refund.arguments(), own.action(), requestId, key, digest);
    assertThat(adapter.send(ownAction, refund)).isInstanceOf(RefundAdapter.Succeeded.class);
    assertThat(refundsFor("order-A-2"))
        .singleElement()
        .satisfies(
            r -> assertThat(r).containsEntry("idempotency_key", own.downstreamKey().value()));
  }

  @Test
  void aChangedVersionFailsSafelyAtTheProviderAndInRevalidation() {
    TaskContract task = taskFor(order("order-A-5"));
    RefundCreateArguments args = refund("order-A-5", 500, "USD");
    ResolvedRefund bound = resolved(resolve(task, args));
    // Another refund on the same order changes its version after our resolution.
    ResolvedRefund other = resolved(resolve(task, refund("order-A-5", 700, "USD")));
    assertThat(send(other)).isInstanceOf(RefundAdapter.Succeeded.class);
    // The stale binding is refused by the provider itself (If-Match), and by revalidation.
    assertThat(send(bound)).isEqualTo(new RefundAdapter.NoEffect("VERSION_MISMATCH"));
    assertThat(resolver.revalidate(bound.snapshot(), task, Environment.SANDBOX, args, List.of()))
        .contains(ResolutionRejection.RESOURCE_VERSION_CHANGED);
    assertThat(refundsFor("order-A-5")).hasSize(1);
  }

  @Test
  void aChangedOwnerVoidsTheBindingAndTheProviderRefusesTheRefund() throws SQLException {
    TaskContract task = taskFor(order("order-A-3"));
    RefundCreateArguments args = refund("order-A-3", 500, "USD");
    ResolvedRefund bound = resolved(resolve(task, args));
    // The order is reassigned to customer B in the protected system after resolution.
    try (Connection provider =
            DriverManager.getConnection(
                p.db.jdbcUrl(PostgresFixture.PROVIDER_DATABASE),
                PostgresFixture.PROVIDER_ROLE,
                p.db.providerPassword());
        PreparedStatement move =
            provider.prepareStatement(
                "update provider.orders set customer_id = 'cust-B' where tenant_id ="
                    + " 'tenant-acme' and order_id = 'order-A-3'")) {
      assertThat(move.executeUpdate()).isEqualTo(1);
    }
    // Revalidation before the effect: the order is no longer customer A's.
    assertThat(resolver.revalidate(bound.snapshot(), task, Environment.SANDBOX, args, List.of()))
        .contains(ResolutionRejection.TARGET_NOT_FOUND);
    // Even the stale binding sent anyway is refused by the provider (owner and version).
    assertThat(send(bound)).isEqualTo(new RefundAdapter.NoEffect("NOT_FOUND"));
    assertThat(refundsFor("order-A-3")).isEmpty();
  }

  @Test
  void aMismatchedRecipientIsRefusedByTheProvider() {
    TaskContract task = taskFor(order("order-A-7"));
    ResolvedRefund refund = resolved(resolve(task, refund("order-A-7", 300, "USD")));
    // FuzeGate always sends the order's own payment; a raw request naming customer A's other
    // payment (bypassing FuzeGate) is refused by the provider itself.
    assertThat(
            rawRefund(
                "order-A-7",
                300,
                "pay-A-1",
                refund.snapshot().orderVersion(),
                DownstreamKey.generate(new SecureRandom())))
        .startsWith("409 ")
        .contains("RECIPIENT_MISMATCH");
    assertThat(refundsFor("order-A-7")).isEmpty();
  }

  @Test
  void currencyAndDeclaredSemanticsArePreconditionsBeforeAnyEffect() {
    TaskContract task = taskFor(order("order-A-4"));
    assertThat(resolve(task, refund("order-A-4", 100, "USD")))
        .isEqualTo(rejected(ResolutionRejection.CURRENCY_MISMATCH));
    // An adapter that cannot bind a resource version is denied, not approximated by a re-read.
    AdapterSupport unconditional =
        new AdapterSupport(
            RefundAdapter.SUPPORT.adapter(),
            Operation.REFUND_CREATE,
            AdapterSupport.ConditionalWrite.NONE,
            RefundAdapter.SUPPORT.idempotency(),
            RefundAdapter.SUPPORT.keyRetention(),
            RefundAdapter.SUPPORT.receipts(),
            RefundAdapter.SUPPORT.lookup(),
            RefundAdapter.SUPPORT.cancellation(),
            RefundAdapter.SUPPORT.maxEffect(),
            true);
    long before = p.providerAccesses("order-A-6");
    assertThat(
            new RefundTargetResolver(adapter, unconditional)
                .resolve(
                    taskFor(order("order-A-6")),
                    Environment.SANDBOX,
                    refund("order-A-6", 100, "USD"),
                    List.of()))
        .isEqualTo(rejected(ResolutionRejection.ADAPTER_UNSUPPORTED));
    assertThat(p.providerAccesses("order-A-6")).isEqualTo(before);
    assertThat(refundsFor("order-A-4")).isEmpty();
  }

  @Test
  void selectorsAreBoundedOrSnapshottedAndStaleSnapshotsFailSafely() {
    ResourceSelector dynamic3 =
        new ResourceSelector(
            SelectorField.CUSTOMER_ID,
            List.of(new ResourceId("cust-A")),
            SelectorMembership.BOUNDED_DYNAMIC,
            3);
    RefundCreateArguments args = refund("order-A-8", 200, "USD");
    // Customer A has more orders than the bound: the dynamic rule authorizes nothing.
    assertThat(resolve(taskFor(selector(dynamic3)), args))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_BOUND_EXCEEDED));
    ResourceSelector dynamic50 =
        new ResourceSelector(
            SelectorField.CUSTOMER_ID,
            List.of(new ResourceId("cust-A")),
            SelectorMembership.BOUNDED_DYNAMIC,
            50);
    ResolvedRefund viaDynamic = resolved(resolve(taskFor(selector(dynamic50)), args));
    assertThat(viaDynamic.snapshot().customer()).isEqualTo(new ResourceId("cust-A"));

    // SNAPSHOT membership needs the approved snapshot of this contract version.
    ResourceSelector snapshotSelector =
        new ResourceSelector(
            SelectorField.CUSTOMER_ID,
            List.of(new ResourceId("cust-A")),
            SelectorMembership.SNAPSHOT,
            50);
    TaskContract snapshotTask = taskFor(selector(snapshotSelector));
    SelectorSnapshot approvedWithout =
        new SelectorSnapshot(
            snapshotTask.taskId(),
            snapshotTask.contractVersion(),
            snapshotTask.contractDigest(),
            ResourceKind.ORDER,
            snapshotSelector,
            List.of(new ResourceId("order-A-1")),
            Instant.now());
    assertThat(resolver.resolve(snapshotTask, Environment.SANDBOX, args, List.of(approvedWithout)))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_SNAPSHOT_MISSING));
    SelectorSnapshot approvedWith =
        new SelectorSnapshot(
            snapshotTask.taskId(),
            snapshotTask.contractVersion(),
            snapshotTask.contractDigest(),
            ResourceKind.ORDER,
            snapshotSelector,
            List.of(new ResourceId("order-A-1"), new ResourceId("order-A-8")),
            Instant.now());
    ResolvedRefund bound =
        resolved(resolver.resolve(snapshotTask, Environment.SANDBOX, args, List.of(approvedWith)));

    // The approved target snapshot goes stale when the order changes before the effect.
    assertThat(
            send(resolved(resolve(taskFor(order("order-A-8")), refund("order-A-8", 100, "USD")))))
        .isInstanceOf(RefundAdapter.Succeeded.class);
    Optional<ResolutionRejection> stale =
        resolver.revalidate(
            bound.snapshot(), snapshotTask, Environment.SANDBOX, args, List.of(approvedWith));
    assertThat(stale).contains(ResolutionRejection.RESOURCE_VERSION_CHANGED);
    assertThat(stale.get().requiresNewApproval()).isTrue();
    assertThat(send(bound)).isEqualTo(new RefundAdapter.NoEffect("VERSION_MISMATCH"));
    assertThat(refundsFor("order-A-8")).hasSize(1);
  }

  @Test
  @Tag("AT-TASK-22")
  void paymentSelectorsAreEnforcedAgainstTheProvidersPaymentMembership() {
    RefundCreateArguments args = refund("order-A-2", 100, "USD");
    java.util.function.Function<ResourceSelector, TaskContract> withPayments =
        selector ->
            taskFor(
                order("order-A-2"),
                new ResourceScope(
                    ResourceKind.PAYMENT,
                    ScopeMode.SELECTOR,
                    Optional.empty(),
                    Optional.of(selector)));
    // Customer A has more payments than the bound: the dynamic payment rule authorizes nothing,
    // although the owner matches the selector's customer.
    assertThat(
            resolve(
                withPayments.apply(
                    new ResourceSelector(
                        SelectorField.CUSTOMER_ID,
                        List.of(new ResourceId("cust-A")),
                        SelectorMembership.BOUNDED_DYNAMIC,
                        3)),
                args))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_BOUND_EXCEEDED));
    // Within the bound, the provider's payment listing contains the order's own payment.
    assertThat(
            resolved(
                    resolve(
                        withPayments.apply(
                            new ResourceSelector(
                                SelectorField.CUSTOMER_ID,
                                List.of(new ResourceId("cust-A")),
                                SelectorMembership.BOUNDED_DYNAMIC,
                                50)),
                        args))
                .snapshot()
                .payment())
        .isEqualTo(new ResourceId("pay-A-2"));

    // SNAPSHOT payment membership needs the approved payment snapshot of this contract version.
    ResourceSelector snapshotSelector =
        new ResourceSelector(
            SelectorField.CUSTOMER_ID,
            List.of(new ResourceId("cust-A")),
            SelectorMembership.SNAPSHOT,
            50);
    TaskContract snapshotTask = withPayments.apply(snapshotSelector);
    java.util.function.BiFunction<ResourceKind, String, SelectorSnapshot> approved =
        (kind, member) ->
            new SelectorSnapshot(
                snapshotTask.taskId(),
                snapshotTask.contractVersion(),
                snapshotTask.contractDigest(),
                kind,
                snapshotSelector,
                List.of(new ResourceId(member)),
                Instant.now());
    assertThat(resolve(snapshotTask, args))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_SNAPSHOT_MISSING));
    assertThat(
            resolver.resolve(
                snapshotTask,
                Environment.SANDBOX,
                args,
                List.of(approved.apply(ResourceKind.ORDER, "pay-A-2"))))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_SNAPSHOT_MISSING));
    assertThat(
            resolver.resolve(
                snapshotTask,
                Environment.SANDBOX,
                args,
                List.of(approved.apply(ResourceKind.PAYMENT, "pay-A-1"))))
        .isEqualTo(rejected(ResolutionRejection.PAYMENT_NOT_IN_SCOPE));
    assertThat(
            resolver.resolve(
                snapshotTask,
                Environment.SANDBOX,
                args,
                List.of(approved.apply(ResourceKind.PAYMENT, "pay-A-2"))))
        .isInstanceOf(Resolution.Resolved.class);
  }

  private static ResourceScope selector(ResourceSelector selector) {
    return new ResourceScope(
        ResourceKind.ORDER, ScopeMode.SELECTOR, Optional.empty(), Optional.of(selector));
  }
}
