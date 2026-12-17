package dev.fuzegate.adapters.payments;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.fuzegate.adapters.support.SupportReadAdapter;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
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
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.domain.adapter.SemanticRequirements;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import dev.fuzegate.domain.idempotency.IdempotencyRecord;
import dev.fuzegate.domain.idempotency.IdempotencyRecords;
import dev.fuzegate.domain.idempotency.IdempotencyScope;
import dev.fuzegate.domain.idempotency.SendBinding;
import dev.fuzegate.domain.idempotency.SendRejection;
import dev.fuzegate.domain.resolution.MemberListing;
import dev.fuzegate.domain.resolution.OrderFacts;
import dev.fuzegate.domain.resolution.RefundScope;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.domain.resolution.TargetSnapshot;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The refund adapter against a stub provider: facts come only from the provider's answer (with a
 * consistent ETag); a refund is sent only for a trusted resolved action whose committed idempotency
 * record binds that action and its canonical request inside the resend window, and it carries the
 * stored downstream key, the bound version and the original payment; outcomes are classified
 * conservatively; and an uncertain outcome is resolved by sending the same action again (the same
 * stored key) or looking it up, never by minting a new key.
 */
@Tag("AT-RECON-01")
@Tag("AT-RECON-03")
@Tag("INV-08")
@Tag("TINV-03")
class RefundAdapterTest {

  private static final RegisteredDestination PAYMENTS =
      new RegisteredDestination(
          new DestinationId("dest-synthetic-payments"),
          DestinationClass.PAYMENT_PROVIDER,
          Environment.SANDBOX);

  private HttpServer server;
  private final List<String> requests = new CopyOnWriteArrayList<>();
  private final List<Map<String, String>> headers = new CopyOnWriteArrayList<>();
  private final AtomicReference<Handler> handler = new AtomicReference<>();

  /** Effects the stub provider made, by idempotency key (its own replay store). */
  private final Map<String, String> effects = new ConcurrentHashMap<>();

  /**
   * Committed records as the store would return them, by scope; the store clock is {@link #now}.
   */
  private final Map<IdempotencyScope, IdempotencyRecord> committed = new ConcurrentHashMap<>();

  private final AtomicReference<Instant> now = new AtomicReference<>(Instant.now());

  private final IdempotencyRecords records =
      scope ->
          Optional.ofNullable(committed.get(scope))
              .map(r -> new IdempotencyRecords.Committed(r, now.get()));

  private interface Handler {
    void handle(HttpExchange exchange) throws IOException;
  }

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
    server.createContext(
        "/",
        exchange -> {
          requests.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
          headers.add(
              Map.of(
                  "If-Match", String.valueOf(exchange.getRequestHeaders().getFirst("If-Match")),
                  "Idempotency-Key",
                      String.valueOf(exchange.getRequestHeaders().getFirst("Idempotency-Key")),
                  "Request-Deadline",
                      String.valueOf(exchange.getRequestHeaders().getFirst("Request-Deadline"))));
          exchange.getResponseHeaders().add("Connection", "close");
          handler.get().handle(exchange);
          exchange.close();
        });
    server.start();
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  private ConstrainedTransport adapterTransport() {
    return new ConstrainedTransport(
        ApprovedDestination.fromBaseUrl(
            PAYMENTS.id(),
            "http://127.0.0.1:" + server.getAddress().getPort(),
            List.of(Cidr.parse("127.0.0.1/32")),
            List.of()),
        () -> "synthetic-provider-key",
        host -> List.of(InetAddress.getLoopbackAddress()),
        Duration.ofSeconds(1),
        Duration.ofSeconds(2));
  }

  private RefundAdapter adapter(Duration timeout) {
    return new RefundAdapter(
        new ConstrainedTransport(
            ApprovedDestination.fromBaseUrl(
                PAYMENTS.id(),
                "http://127.0.0.1:" + server.getAddress().getPort(),
                List.of(Cidr.parse("127.0.0.1/32")),
                List.of()),
            () -> "synthetic-provider-key",
            host -> List.of(InetAddress.getLoopbackAddress()),
            Duration.ofSeconds(1),
            timeout),
        PAYMENTS,
        records);
  }

  private static void reply(HttpExchange exchange, int status, String body, String etag)
      throws IOException {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().add("Content-Type", "application/json");
    if (etag != null) {
      exchange.getResponseHeaders().add("ETag", etag);
    }
    exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
    if (bytes.length > 0) {
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(bytes);
      }
    }
  }

  private static final String ORDER =
      "{\"tenant_id\":\"tenant-acme\",\"order_id\":\"order-A-1\",\"customer_id\":\"cust-A\","
          + "\"status\":\"DELIVERED\",\"items\":[\"Mug\"],\"refundable_remaining\":{"
          + "\"minor_units\":4999,\"currency\":\"USD\"},\"customer_display_name\":\"Alice\","
          + "\"version\":\"v3\",\"payment\":{\"payment_id\":\"pay-A-1\","
          + "\"instrument\":\"pi-card-A-0001\"}}";

  private static final String RECEIPT =
      "{\"refund_id\":\"rf-1\",\"order_id\":\"order-A-1\",\"amount_minor\":1000,"
          + "\"currency\":\"USD\",\"payment_id\":\"pay-A-1\",\"status\":\"COMPLETED\"}";

  private static ResolvedRefund resolved() {
    return new ResolvedRefund(
        new RefundCreateArguments(
            new ResourceId("order-A-1"), new Money(1_000, "USD"), RefundReason.DAMAGED),
        new TargetSnapshot(
            new TenantId("tenant-acme"),
            new TaskId("task-a"),
            1,
            new ResourceId("order-A-1"),
            new ResourceId("cust-A"),
            new ResourceId("pay-A-1"),
            new ExternalRef("pi-card-A-0001"),
            PAYMENTS,
            RefundScope.Basis.EXACT_ORDER,
            "v3"),
        new Money(4_999, "USD"));
  }

  /**
   * The trusted resolved action of a refund proposal with these arguments: its request digest is
   * the canonical digest of the proposal, and its targets and destination are the resolution's.
   */
  static ResolvedAction action(ResolvedRefund refund, RefundCreateArguments proposed, String id) {
    RequestId requestId = new RequestId("req-" + id);
    IdempotencyKey key = new IdempotencyKey("idem-" + id);
    return new ResolvedAction(
        new ActionId("act-" + id),
        requestId,
        key,
        new ActionProposal(requestId, key, Optional.empty(), proposed, Optional.empty())
            .requestDigest(),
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
        SampleContracts.T0);
  }

  static ResolvedAction action(String id) {
    return action(resolved(), resolved().arguments(), id);
  }

  /** The record the store commits for the action (as the broker's claim would), created now. */
  private IdempotencyRecord commit(ResolvedAction action) {
    return commit(
        SendBinding.scopeOf(action), action.requestDigest(), action.actionId(), now.get());
  }

  private IdempotencyRecord commit(
      IdempotencyScope scope, Digest digest, ActionId actionId, Instant created) {
    IdempotencyRecord record =
        new IdempotencyRecord(
            scope,
            digest,
            actionId,
            DownstreamKey.generate(new SecureRandom()),
            created,
            created.plus(Duration.ofDays(6)),
            created.plus(Duration.ofDays(8)));
    committed.put(scope, record);
    return record;
  }

  @Test
  void orderFactsComeFromTheProvidersAnswerWithAConsistentVersion() {
    handler.set(e -> reply(e, 200, ORDER, "\"v3\""));
    RefundAdapter.Facts facts =
        adapter(Duration.ofSeconds(2))
            .order(
                new TenantId("tenant-acme"),
                new ResourceId("order-A-1"),
                Set.of(new ResourceId("cust-B"), new ResourceId("cust-A")));
    assertThat(facts)
        .isEqualTo(
            new RefundAdapter.Found(
                new OrderFacts(
                    new TenantId("tenant-acme"),
                    new ResourceId("order-A-1"),
                    new ResourceId("cust-A"),
                    new ResourceId("pay-A-1"),
                    new ExternalRef("pi-card-A-0001"),
                    new Money(4_999, "USD"),
                    "v3")));
    assertThat(requests)
        .containsExactly(
            "GET /provider/v1/tenants/tenant-acme/orders/order-A-1?customers=cust-A,cust-B");

    handler.set(e -> reply(e, 200, ORDER, "\"v2\""));
    assertThat(
            adapter(Duration.ofSeconds(2))
                .order(
                    new TenantId("tenant-acme"),
                    new ResourceId("order-A-1"),
                    Set.of(new ResourceId("cust-A"))))
        .isEqualTo(new RefundAdapter.Failed("VERSION_INCONSISTENT"));
    handler.set(
        e -> reply(e, 200, ORDER.replace("\"payment\":{", "\"payment\":{\"x\":1,"), "\"v3\""));
    assertThat(
            adapter(Duration.ofSeconds(2))
                .order(
                    new TenantId("tenant-acme"),
                    new ResourceId("order-A-1"),
                    Set.of(new ResourceId("cust-A"))))
        .isInstanceOf(RefundAdapter.Found.class);
    handler.set(e -> reply(e, 200, "{\"tenant_id\":1}", "\"v3\""));
    assertThat(
            adapter(Duration.ofSeconds(2))
                .order(
                    new TenantId("tenant-acme"),
                    new ResourceId("order-A-1"),
                    Set.of(new ResourceId("cust-A"))))
        .isEqualTo(new RefundAdapter.Failed("MALFORMED_RESPONSE"));
    handler.set(e -> reply(e, 404, "", null));
    assertThat(
            adapter(Duration.ofSeconds(2))
                .order(
                    new TenantId("tenant-acme"),
                    new ResourceId("order-B-1"),
                    Set.of(new ResourceId("cust-A"))))
        .isEqualTo(new RefundAdapter.NotFound());
  }

  @Test
  void theRefundCarriesTheStoredKeyTheBoundVersionAndTheOriginalPayment() {
    handler.set(e -> reply(e, 200, RECEIPT, null));
    ResolvedAction action = action("1");
    IdempotencyRecord record = commit(action);
    assertThat(adapter(Duration.ofSeconds(2)).send(action, resolved()))
        .isEqualTo(new RefundAdapter.Succeeded(new ExternalRef("rf-1"), false));
    assertThat(requests)
        .containsExactly(
            "POST /provider/v1/tenants/tenant-acme/orders/order-A-1/refunds?customers=cust-A"
                + "&amount_minor=1000&currency=USD&payment_id=pay-A-1");
    assertThat(headers.get(0))
        .containsEntry("If-Match", "\"v3\"")
        .containsEntry("Idempotency-Key", record.downstreamKey().value());
  }

  @Test
  void outcomesAreClassifiedConservatively() {
    ResolvedAction action = action("1");
    commit(action);
    Map<Handler, RefundAdapter.Outcome> cases =
        Map.of(
            e -> reply(e, 412, "{\"code\":\"VERSION_MISMATCH\"}", null),
            new RefundAdapter.NoEffect("VERSION_MISMATCH"),
            e -> reply(e, 409, "{\"code\":\"RECIPIENT_MISMATCH\"}", null),
            new RefundAdapter.NoEffect("RECIPIENT_MISMATCH"),
            e -> reply(e, 422, "{\"code\":\"IDEMPOTENCY_KEY_REUSED\"}", null),
            new RefundAdapter.NoEffect("IDEMPOTENCY_KEY_REUSED"),
            e -> reply(e, 500, "", null),
            new RefundAdapter.Unknown("PROVIDER_STATUS_500"),
            e -> {
              e.getResponseHeaders().add("Location", "http://169.254.169.254/");
              e.sendResponseHeaders(303, -1);
            },
            new RefundAdapter.Unknown("REDIRECT_REFUSED"),
            e -> reply(e, 200, RECEIPT.replace("1000", "9999"), null),
            new RefundAdapter.Unknown("RECEIPT_MISMATCH"),
            e -> reply(e, 200, RECEIPT.replace("pay-A-1", "pay-X-9"), null),
            new RefundAdapter.Unknown("RECEIPT_MISMATCH"),
            e -> reply(e, 200, "not json", null),
            new RefundAdapter.Unknown("MALFORMED_RECEIPT"));
    for (Map.Entry<Handler, RefundAdapter.Outcome> c : cases.entrySet()) {
      handler.set(c.getKey());
      assertThat(adapter(Duration.ofSeconds(2)).send(action, resolved())).isEqualTo(c.getValue());
    }
  }

  /**
   * Plan PHASE 7 (FG-011): timeout, too-early and rate-limit answers are not proof of no effect,
   * whatever body they carry.
   */
  @Test
  @Tag("AT-PLAN-07")
  void gatewayStyleRefusalsAreUnknownNotNoEffect() {
    ResolvedAction action = action("1");
    commit(action);
    for (int status : new int[] {408, 425, 429}) {
      handler.set(e -> reply(e, status, "{\"code\":\"BUSY\"}", null));
      assertThat(adapter(Duration.ofSeconds(2)).send(action, resolved()))
          .as("status " + status)
          .isEqualTo(new RefundAdapter.Unknown("PROVIDER_STATUS_" + status));
    }
    // An ordinary refusal by the provider is still no effect.
    handler.set(e -> reply(e, 409, "{\"code\":\"EXCEEDS_REFUNDABLE\"}", null));
    assertThat(adapter(Duration.ofSeconds(2)).send(action, resolved()))
        .isEqualTo(new RefundAdapter.NoEffect("EXCEEDS_REFUNDABLE"));
  }

  /**
   * Phase 10: a pending provider job (202) is accepted, not a success; a failed job is no effect; a
   * receipt without its status is malformed (UNKNOWN), never assumed complete; a late request is
   * refused by the provider with no effect.
   */
  @Test
  void asynchronousJobsAndDeadlinesAreClassifiedConservatively() {
    ResolvedAction action = action("1");
    commit(action);
    String settled = RECEIPT.replace(",\"status\":\"COMPLETED\"", "");
    Map<Handler, RefundAdapter.Outcome> cases =
        Map.of(
            e ->
                reply(
                    e,
                    202,
                    settled.replace(
                        "}",
                        ",\"status\":\"PENDING\",\"job_id\":\"job-1\",\"cancellable\":true,"
                            + "\"job_deadline\":\"2026-09-27T12:00:00Z\"}"),
                    null),
            new RefundAdapter.Accepted(
                new ExternalRef("rf-1"), "job-1", true, Instant.parse("2026-09-27T12:00:00Z")),
            e -> reply(e, 200, settled.replace("}", ",\"status\":\"FAILED\"}"), null),
            new RefundAdapter.NoEffect("PROVIDER_JOB_FAILED"),
            e -> reply(e, 200, settled, null),
            new RefundAdapter.Unknown("MALFORMED_RECEIPT"),
            e -> reply(e, 409, "{\"code\":\"DEADLINE_EXCEEDED\"}", null),
            new RefundAdapter.NoEffect("DEADLINE_EXCEEDED"));
    for (Map.Entry<Handler, RefundAdapter.Outcome> c : cases.entrySet()) {
      handler.set(c.getKey());
      assertThat(
              adapter(Duration.ofSeconds(2))
                  .send(action, resolved(), Optional.of(Instant.now().plusSeconds(15))))
          .isEqualTo(c.getValue());
    }
    assertThat(headers.get(headers.size() - 1).get("Request-Deadline")).isNotEqualTo("null");
  }

  @Test
  void aLostResponseIsUnknownAndIsResolvedWithTheSameKeyNeverANewOne() {
    // The stub provider performs the refund, then the response is lost (too slow).
    handler.set(
        e -> {
          String key = e.getRequestHeaders().getFirst("Idempotency-Key");
          boolean replay = effects.putIfAbsent(key, "rf-1") != null;
          if (!replay) {
            try {
              Thread.sleep(1_500);
            } catch (InterruptedException ex) {
              Thread.currentThread().interrupt();
            }
          }
          reply(e, 200, RECEIPT, null);
        });
    ResolvedAction action = action("1");
    IdempotencyRecord record = commit(action);
    RefundAdapter slow = adapter(Duration.ofMillis(500));
    assertThat(slow.send(action, resolved())).isInstanceOf(RefundAdapter.Unknown.class);
    // Sending the same action again inside the resend window reuses the one stored key; the
    // provider replays.
    assertThat(slow.send(action, resolved()))
        .isEqualTo(new RefundAdapter.Succeeded(new ExternalRef("rf-1"), false));
    assertThat(effects).hasSize(1);
    assertThat(headers.stream().map(h -> h.get("Idempotency-Key")).distinct())
        .containsExactly(record.downstreamKey().value());

    // Once the store's clock passes the resend deadline, nothing is sent: reconcile by lookup.
    int sent = requests.size();
    now.set(record.resendDeadline());
    assertThat(slow.send(action, resolved()))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.RESEND_WINDOW_CLOSED));
    now.set(record.expiresAt());
    assertThat(slow.send(action, resolved()))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.RESEND_WINDOW_CLOSED));
    assertThat(requests).hasSize(sent);
    IdempotencyRecord old = record;
    handler.set(e -> reply(e, 200, RECEIPT, null));
    assertThat(slow.findByKey(new TenantId("tenant-acme"), old.downstreamKey()))
        .isEqualTo(
            new RefundAdapter.ReceiptFound(
                new ExternalRef("rf-1"),
                new ResourceId("order-A-1"),
                new Money(1_000, "USD"),
                new ResourceId("pay-A-1")));
    handler.set(e -> reply(e, 404, "", null));
    assertThat(slow.findByKey(new TenantId("tenant-acme"), old.downstreamKey()))
        .isEqualTo(new RefundAdapter.ReceiptAbsent());
  }

  @Test
  void aRefundCannotUseARecordOfAnotherOperationActionRequestOrderOrAmount() {
    handler.set(e -> reply(e, 200, RECEIPT, null));
    RefundAdapter adapter = adapter(Duration.ofSeconds(2));
    ResolvedAction action = action("1");
    IdempotencyScope own = SendBinding.scopeOf(action);
    Instant created = now.get();

    // No committed record at all.
    assertThat(adapter.send(action, resolved()))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.RECORD_MISSING));
    // A record committed for another operation under the same caller key is not this scope's.
    commit(
        new IdempotencyScope(
            own.tenant(), own.principal(), own.workload(), Operation.CUSTOMER_REPLY, own.key()),
        action.requestDigest(),
        action.actionId(),
        created);
    assertThat(adapter.send(action, resolved()))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.RECORD_MISSING));
    // A store answering with a record of another tenant/operation is refused, not trusted.
    IdempotencyRecords confused =
        scope ->
            Optional.of(
                new IdempotencyRecords.Committed(
                    new IdempotencyRecord(
                        new IdempotencyScope(
                            new TenantId("tenant-globex"),
                            own.principal(),
                            own.workload(),
                            Operation.CUSTOMER_REPLY,
                            own.key()),
                        action.requestDigest(),
                        action.actionId(),
                        DownstreamKey.generate(new SecureRandom()),
                        created,
                        created.plus(Duration.ofDays(6)),
                        created.plus(Duration.ofDays(8))),
                    created));
    assertThat(new RefundAdapter(adapterTransport(), PAYMENTS, confused).send(action, resolved()))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.RECORD_SCOPE_MISMATCH));
    // The scope's record was created for another action.
    commit(own, action.requestDigest(), new ActionId("act-other"), created);
    assertThat(adapter.send(action, resolved()))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.RECORD_FOR_ANOTHER_ACTION));
    // The scope's record was created for another canonical request: another amount or order.
    for (RefundCreateArguments other :
        List.of(
            new RefundCreateArguments(
                new ResourceId("order-A-1"), new Money(2_000, "USD"), RefundReason.DAMAGED),
            new RefundCreateArguments(
                new ResourceId("order-A-2"), new Money(1_000, "USD"), RefundReason.DAMAGED))) {
      Digest otherDigest =
          new ActionProposal(
                  action.requestId(),
                  action.idempotencyKey(),
                  Optional.empty(),
                  other,
                  Optional.empty())
              .requestDigest();
      commit(own, otherDigest, action.actionId(), created);
      assertThat(adapter.send(action, resolved()))
          .as(other.toString())
          .isEqualTo(new RefundAdapter.Refused(SendRejection.REQUEST_DIGEST_MISMATCH));
    }
    // An action for another amount or order than its resolution is refused before the store.
    for (RefundCreateArguments other :
        List.of(
            new RefundCreateArguments(
                new ResourceId("order-A-1"), new Money(2_000, "USD"), RefundReason.DAMAGED),
            new RefundCreateArguments(
                new ResourceId("order-A-2"), new Money(1_000, "USD"), RefundReason.DAMAGED))) {
      ResolvedAction mismatched = action(resolved(), other, "2");
      commit(mismatched);
      assertThat(adapter.send(mismatched, resolved()))
          .as(other.toString())
          .isEqualTo(new RefundAdapter.Refused(SendRejection.RESOLUTION_MISMATCH));
    }
    // An unreadable store fails closed.
    assertThat(
            new RefundAdapter(
                    adapterTransport(),
                    PAYMENTS,
                    scope -> {
                      throw new IllegalStateException("down");
                    })
                .send(action, resolved()))
        .isEqualTo(new RefundAdapter.Refused(SendRejection.RECORD_UNAVAILABLE));
    // None of these reached the provider.
    assertThat(requests).isEmpty();
    assertThat(effects).isEmpty();
  }

  @Test
  void noCallerCanBuildACommandOrChooseTheDownstreamKey() {
    // The only write takes the trusted action and its resolution; the key always comes from the
    // committed record the adapter reads itself. The one exception is the read-only
    // reconciliation lookup by key (GET), which cannot cause an effect.
    List<Class<?>> forbidden =
        List.of(DownstreamKey.class, IdempotencyRecord.class, IdempotencyRecords.Committed.class);
    Arrays.stream(RefundAdapter.class.getDeclaredMethods())
        .filter(m -> !Modifier.isPrivate(m.getModifiers()))
        .filter(m -> !m.getName().equals("findByKey"))
        .forEach(
            m ->
                assertThat(m.getParameterTypes())
                    .as(m.toString())
                    .doesNotContainAnyElementsOf(forbidden)
                    .noneMatch(t -> t.getSimpleName().equals("RefundCommand")));
    assertThat(
            Arrays.stream(RefundAdapter.class.getDeclaredMethods())
                .filter(m -> Modifier.isPublic(m.getModifiers()))
                .filter(m -> m.getName().equals("send"))
                .map(m -> List.of(m.getParameterTypes())))
        // Phase 10 adds only a provider start deadline, never a key or a command.
        .containsExactlyInAnyOrder(
            List.of(ResolvedAction.class, ResolvedRefund.class),
            List.of(ResolvedAction.class, ResolvedRefund.class, java.util.Optional.class));
    Class<?> command =
        Arrays.stream(RefundAdapter.class.getDeclaredClasses())
            .filter(c -> c.getSimpleName().equals("RefundCommand"))
            .findFirst()
            .orElseThrow();
    assertThat(Modifier.isPrivate(command.getModifiers())).isTrue();
    assertThat(command.isRecord()).isFalse();
    assertThat(command.getDeclaredConstructors())
        .allMatch(c -> Modifier.isPrivate(c.getModifiers()));
    assertThat(
            Arrays.stream(command.getDeclaredMethods())
                .filter(m -> !Modifier.isPrivate(m.getModifiers())))
        .isEmpty();
  }

  @Test
  void membershipListingsAreTheProvidersForOrdersAndPaymentsOnly() {
    handler.set(
        e ->
            reply(
                e,
                200,
                e.getRequestURI().getPath().endsWith("/payments")
                    ? "{\"tenant_id\":\"tenant-acme\",\"customer_id\":\"cust-A\","
                        + "\"payment_ids\":[\"pay-A-1\",\"pay-A-2\"],\"complete\":true}"
                    : "{\"tenant_id\":\"tenant-acme\",\"customer_id\":\"cust-A\","
                        + "\"order_ids\":[\"order-A-1\"],\"complete\":false}",
                null));
    RefundAdapter adapter = adapter(Duration.ofSeconds(2));
    TenantId tenant = new TenantId("tenant-acme");
    Set<ResourceId> customers = Set.of(new ResourceId("cust-A"));
    assertThat(adapter.members(tenant, ResourceKind.PAYMENT, customers, 3))
        .contains(
            new MemberListing(List.of(new ResourceId("pay-A-1"), new ResourceId("pay-A-2")), true));
    assertThat(adapter.members(tenant, ResourceKind.ORDER, customers, 3))
        .contains(new MemberListing(List.of(new ResourceId("order-A-1")), false));
    assertThat(requests)
        .containsExactly(
            "GET /provider/v1/tenants/tenant-acme/customers/cust-A/payments?limit=3",
            "GET /provider/v1/tenants/tenant-acme/customers/cust-A/orders?limit=3");
    // No authoritative listing exists for other kinds: no membership, and no request.
    assertThat(adapter.members(tenant, ResourceKind.TICKET, customers, 3)).isEmpty();
    assertThat(adapter.members(tenant, ResourceKind.CUSTOMER, customers, 3)).isEmpty();
    assertThat(requests).hasSize(2);
  }

  @Test
  @Tag("AT-BUD-06")
  void theDeclaredCostGivesASafeSpendBound() {
    // Pinned: JdbcBudgetLedgerIT repeats these declarations (the broker cannot load adapters).
    assertThat(RefundAdapter.SUPPORT.maxEffect())
        .isEqualTo(
            new dev.fuzegate.domain.adapter.AdapterSupport.EffectLimit(
                Optional.of(new Money(10_000, "USD")), 1));
    assertThat(RefundAdapter.SUPPORT.rejectionMeansNoEffect()).isTrue();
    assertThat(RefundAdapter.COST)
        .isEqualTo(
            new dev.fuzegate.domain.budget.CostDeclaration(
                RefundAdapter.ADAPTER,
                Operation.REFUND_CREATE,
                dev.fuzegate.domain.budget.CostDeclaration.CostBasis.EXACT_REQUESTED_AMOUNT,
                Duration.ZERO));
    // Exact, synchronous cost and "a refusal moved nothing": nothing beyond the reserved limit.
    assertThat(
            dev.fuzegate.domain.budget.OvershootBound.beyondLimit(
                RefundAdapter.SUPPORT, RefundAdapter.COST, 8))
        .hasValue(0);
    assertThat(SupportReadAdapter.COST.basis())
        .isEqualTo(dev.fuzegate.domain.budget.CostDeclaration.CostBasis.NO_COST);
  }

  @Test
  void declaredSemanticsSatisfyWhatEachOperationRequires() {
    assertThat(
            SemanticRequirements.missing(
                RefundAdapter.SUPPORT,
                Operation.REFUND_CREATE,
                Optional.of(SampleContracts.usd(1_000))))
        .isEmpty();
    // Above the declared maximum effect of one call: denied, not split or approximated.
    assertThat(
            SemanticRequirements.missing(
                RefundAdapter.SUPPORT,
                Operation.REFUND_CREATE,
                Optional.of(SampleContracts.usd(10_001))))
        .containsExactly("MAX_EFFECT");
    assertThat(
            SemanticRequirements.missing(
                SupportReadAdapter.SUPPORT, Operation.SUPPORT_READ, Optional.empty()))
        .isEmpty();
    assertThatThrownBy(
            () ->
                new RefundAdapter(
                    new ConstrainedTransport(
                        ApprovedDestination.fromBaseUrl(
                            new DestinationId("dest-other"),
                            "http://127.0.0.1:1",
                            List.of(Cidr.parse("127.0.0.1/32")),
                            List.of()),
                        () -> "k"),
                    PAYMENTS,
                    records))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
