package dev.fuzegate.adapters.payments;

import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.ProtocolHeader;
import dev.fuzegate.adapters.transport.RequestPath;
import dev.fuzegate.adapters.transport.TransportResult;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.domain.adapter.AdapterSupport;
import dev.fuzegate.domain.adapter.PaymentsDeclarations;
import dev.fuzegate.domain.budget.CostDeclaration;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import dev.fuzegate.domain.idempotency.IdempotencyRecord;
import dev.fuzegate.domain.idempotency.IdempotencyRecords;
import dev.fuzegate.domain.idempotency.SendBinding;
import dev.fuzegate.domain.idempotency.SendRejection;
import dev.fuzegate.domain.resolution.MemberListing;
import dev.fuzegate.domain.resolution.OrderFacts;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The payments adapter for {@code refund.create} (ADR-0010). Component use only while sensitive
 * dispatch is disabled: nothing routes an agent request here.
 *
 * <ul>
 *   <li>{@link #order} reads authoritative order facts (owner, original payment and instrument,
 *       refundable remaining amount, currency, version/ETag) from the one approved destination.
 *   <li>{@link #send} is the only write. It takes a trusted {@link ResolvedAction} and its own
 *       {@link ResolvedRefund}, never a key: it reads the committed {@link IdempotencyRecord} of
 *       the action's scope itself and sends only if that record was created for this action and its
 *       canonical request digest and the store's clock says the resend window is open. The
 *       downstream key is always the stored one, and the provider enforces the bound version
 *       ({@code If-Match}), the payment and the key itself.
 *   <li>{@link #findByKey} is the authoritative lookup used after an uncertain outcome.
 * </ul>
 */
public final class RefundAdapter {

  public static final AdapterId ADAPTER = PaymentsDeclarations.ADAPTER;

  /** What the synthetic payments provider guarantees (see {@link PaymentsDeclarations}). */
  public static final AdapterSupport SUPPORT = PaymentsDeclarations.SUPPORT;

  /** How the synthetic payments provider charges (see {@link PaymentsDeclarations}). */
  public static final CostDeclaration COST = PaymentsDeclarations.COST;

  /** Order-fact lookup outcome. */
  public sealed interface Facts permits Found, NotFound, Failed {}

  /**
   * The order exists for this tenant and one of the customers.
   *
   * @param facts authoritative facts
   */
  public record Found(OrderFacts facts) implements Facts {}

  /** No such order for this tenant among these customers (existence is never disclosed). */
  public record NotFound() implements Facts {}

  /**
   * The lookup failed closed.
   *
   * @param reason stable reason code
   */
  public record Failed(String reason) implements Facts {}

  /** Refund outcome, classified conservatively. */
  public sealed interface Outcome permits Refused, Succeeded, Accepted, NoEffect, Unknown {}

  /**
   * FuzeGate refused to send: the provider was not contacted.
   *
   * @param reason why the committed record or the resolution does not authorize this send
   */
  public record Refused(SendRejection reason) implements Outcome {}

  /**
   * The provider confirmed the refund; the receipt matched the command exactly.
   *
   * @param refundId provider receipt reference
   * @param replayed the provider replayed an earlier result for the same key and request
   */
  public record Succeeded(ExternalRef refundId, boolean replayed) implements Outcome {}

  /**
   * The provider accepted the refund as an asynchronous job (202): the effect is not yet
   * established and may still fail. The outcome stays UNKNOWN until reconciliation finds the job
   * settled; the job's identity, cancellability and deadline are recorded durably.
   *
   * @param refundId provider reference of the pending refund
   * @param jobId provider job id
   * @param cancellable whether the provider can still cancel the job
   * @param deadline when the provider says the job will be settled by
   */
  public record Accepted(ExternalRef refundId, String jobId, boolean cancellable, Instant deadline)
      implements Outcome {}

  /**
   * Definitely no effect from this request: nothing was sent, or the provider refused it (the
   * declaration states that a 4xx means no effect).
   *
   * @param reason stable reason code
   */
  public record NoEffect(String reason) implements Outcome {}

  /**
   * The refund may or may not have happened. Never resend with a new key; reconcile with {@link
   * #findByKey} (or {@link #send} the same action again while its record's resend window is open,
   * which reuses the stored key).
   *
   * @param reason stable reason code
   */
  public record Unknown(String reason) implements Outcome {}

  /** Lookup-by-key outcome. */
  public sealed interface Receipt
      permits ReceiptFound, ReceiptPending, ReceiptFailed, ReceiptAbsent, ReceiptUnavailable {}

  /**
   * The provider holds a refund for the key.
   *
   * @param refundId provider reference
   * @param order order refunded
   * @param amount amount refunded
   * @param payment payment refunded to
   */
  public record ReceiptFound(
      ExternalRef refundId, ResourceId order, Money amount, ResourceId payment)
      implements Receipt {}

  /**
   * The provider holds a pending asynchronous refund for the key: no settled effect yet.
   *
   * @param refundId provider reference
   * @param jobId provider job id
   * @param cancellable whether the provider can still cancel it
   * @param deadline the provider's settlement deadline
   */
  public record ReceiptPending(
      ExternalRef refundId, String jobId, boolean cancellable, Instant deadline)
      implements Receipt {}

  /**
   * The provider's job for the key failed or was cancelled: the provider states no refund took
   * effect.
   *
   * @param refundId provider reference of the failed refund
   */
  public record ReceiptFailed(ExternalRef refundId) implements Receipt {}

  /** The provider has no refund for this key. */
  public record ReceiptAbsent() implements Receipt {}

  /**
   * The provider could not be asked; the outcome stays unknown.
   *
   * @param reason stable reason code
   */
  public record ReceiptUnavailable(String reason) implements Receipt {}

  /**
   * One refund request. Deliberately not constructible outside this class: only {@link #send}
   * builds it, from a trusted resolution and the committed record's own downstream key, so no
   * caller can choose the key, amount, payment or version sent.
   */
  private static final class RefundCommand {

    private final TenantId tenant;
    private final ResourceId customer;
    private final ResourceId order;
    private final ResourceId payment;
    private final Money amount;
    private final String version;
    private final DownstreamKey key;
    private final Optional<Instant> deadline;

    private RefundCommand(
        ResolvedRefund refund, IdempotencyRecord record, Optional<Instant> deadline) {
      this.tenant = refund.snapshot().tenant();
      this.customer = refund.snapshot().customer();
      this.order = refund.snapshot().order();
      this.payment = refund.snapshot().payment();
      this.amount = refund.arguments().amount();
      this.version = refund.snapshot().orderVersion();
      this.key = record.downstreamKey();
      this.deadline = deadline;
    }
  }

  private final ConstrainedTransport transport;
  private final RegisteredDestination destination;
  private final IdempotencyRecords records;

  public RefundAdapter(
      ConstrainedTransport transport,
      RegisteredDestination destination,
      IdempotencyRecords records) {
    if (!transport.destination().id().equals(destination.id())) {
      throw new IllegalArgumentException("transport and registration name different destinations");
    }
    this.transport = transport;
    this.destination = destination;
    this.records = records;
  }

  public RegisteredDestination destination() {
    return destination;
  }

  /** Authoritative order facts, restricted to the given customers by the provider itself. */
  public Facts order(TenantId tenant, ResourceId order, Set<ResourceId> customers) {
    RequestPath path =
        RequestPath.of("provider", "v1", "tenants")
            .id(tenant)
            .fixed("orders")
            .id(order)
            .query("customers", sorted(customers))
            .build();
    TransportResult result = transport.get(path, Answer.MAX_BYTES);
    if (!(result instanceof TransportResult.Answered answered)) {
      return new Failed(
          result instanceof TransportResult.NotSent n && n.destinationRejected()
              ? "DESTINATION_REJECTED"
              : "PROVIDER_UNAVAILABLE");
    }
    if (answered.status() == 404) {
      return new NotFound();
    }
    if (answered.status() != 200 || answered.tooLarge()) {
      return new Failed(answered.tooLarge() ? "RESPONSE_TOO_LARGE" : "PROVIDER_REJECTED");
    }
    try {
      Answer body = Answer.parse(answered.body());
      String version = body.string("version");
      if (!answered.etag().equals(Optional.of("\"" + version + "\""))) {
        return new Failed("VERSION_INCONSISTENT");
      }
      Answer remaining = body.object("refundable_remaining");
      Answer payment = body.object("payment");
      return new Found(
          new OrderFacts(
              new TenantId(body.string("tenant_id")),
              new ResourceId(body.string("order_id")),
              new ResourceId(body.string("customer_id")),
              new ResourceId(payment.string("payment_id")),
              new ExternalRef(payment.string("instrument")),
              new Money(remaining.integer("minor_units"), remaining.string("currency")),
              version));
    } catch (RuntimeException e) {
      return new Failed("MALFORMED_RESPONSE");
    }
  }

  /**
   * Current orders or payments of the given customers, as the provider lists them, at most {@code
   * maxMembers} in total; the listing is incomplete when there are more (the selector is then over
   * its bound). Other kinds have no authoritative listing here: empty.
   */
  public Optional<MemberListing> members(
      TenantId tenant, ResourceKind kind, Set<ResourceId> customers, long maxMembers) {
    if (maxMembers < 1 || maxMembers > 1_000 || customers.isEmpty() || customers.size() > 32) {
      return Optional.empty();
    }
    String collection;
    String field;
    switch (kind) {
      case ORDER -> {
        collection = "orders";
        field = "order_ids";
      }
      case PAYMENT -> {
        collection = "payments";
        field = "payment_ids";
      }
      default -> {
        return Optional.empty();
      }
    }
    List<ResourceId> members = new ArrayList<>();
    boolean complete = true;
    for (ResourceId customer : sorted(customers)) {
      RequestPath path =
          RequestPath.of("provider", "v1", "tenants")
              .id(tenant)
              .fixed("customers")
              .id(customer)
              .fixed(collection)
              .query("limit", maxMembers)
              .build();
      TransportResult result = transport.get(path, Answer.MAX_BYTES);
      if (!(result instanceof TransportResult.Answered answered)
          || answered.status() != 200
          || answered.tooLarge()) {
        return Optional.empty();
      }
      try {
        Answer body = Answer.parse(answered.body());
        if (!body.string("tenant_id").equals(tenant.value())
            || !body.string("customer_id").equals(customer.value())) {
          return Optional.empty();
        }
        body.strings(field).forEach(id -> members.add(new ResourceId(id)));
        complete &= body.bool("complete");
      } catch (RuntimeException e) {
        return Optional.empty();
      }
      if (members.size() > maxMembers) {
        complete = false;
        break;
      }
    }
    return Optional.of(new MemberListing(members, complete));
  }

  /**
   * Sends the refund of a trusted resolved action (see the class comment). Nothing is sent unless
   * {@code refund} is the resolution of {@code action} and the committed idempotency record of the
   * action's scope binds this action, its canonical request digest and an open resend window.
   */
  public Outcome send(ResolvedAction action, ResolvedRefund refund) {
    return send(action, refund, Optional.empty());
  }

  /**
   * As {@link #send(ResolvedAction, ResolvedRefund)}, with the latest instant at which the provider
   * may start executing the request ({@code Request-Deadline}). The provider refuses a request that
   * reaches execution later, with no effect, so after that deadline an absent refund is conclusive.
   */
  public Outcome send(ResolvedAction action, ResolvedRefund refund, Optional<Instant> deadline) {
    if (!refund.matches(action)
        || !refund.destination().id().equals(destination.id())
        || !action.adapter().equals(ADAPTER)) {
      return new Refused(SendRejection.RESOLUTION_MISMATCH);
    }
    Optional<IdempotencyRecords.Committed> committed;
    try {
      committed = records.committed(SendBinding.scopeOf(action));
    } catch (RuntimeException e) {
      return new Refused(SendRejection.RECORD_UNAVAILABLE);
    }
    Optional<SendRejection> rejection = SendBinding.check(action, committed);
    if (rejection.isPresent()) {
      return new Refused(rejection.get());
    }
    return create(new RefundCommand(refund, committed.orElseThrow().record(), deadline));
  }

  private Outcome create(RefundCommand command) {
    RequestPath path =
        RequestPath.of("provider", "v1", "tenants")
            .id(command.tenant)
            .fixed("orders")
            .id(command.order)
            .fixed("refunds")
            .query("customers", List.of(command.customer))
            .query("amount_minor", command.amount.minorUnits())
            .queryCurrency("currency", command.amount.currency())
            .query("payment_id", command.payment)
            .build();
    Map<ProtocolHeader, String> headers = new EnumMap<>(ProtocolHeader.class);
    headers.put(ProtocolHeader.IDEMPOTENCY_KEY, command.key.value());
    headers.put(ProtocolHeader.IF_MATCH, "\"" + command.version + "\"");
    command.deadline.ifPresent(
        d ->
            headers.put(
                ProtocolHeader.REQUEST_DEADLINE, d.truncatedTo(ChronoUnit.MILLIS).toString()));
    TransportResult result = transport.post(path, headers, Answer.MAX_BYTES);
    return switch (result) {
      case TransportResult.NotSent notSent -> new NoEffect("NOT_SENT_" + notSent.reason());
      case TransportResult.Uncertain uncertain -> new Unknown(uncertain.reason());
      // A redirect answer to a write may follow an effect; it is never followed.
      case TransportResult.Redirected _ -> new Unknown("REDIRECT_REFUSED");
      case TransportResult.Answered answered -> classify(command, answered);
    };
  }

  private static Outcome classify(RefundCommand command, TransportResult.Answered answered) {
    int status = answered.status();
    if ((status == 200 || status == 202) && !answered.tooLarge()) {
      try {
        Answer body = Answer.parse(answered.body());
        boolean matches =
            body.string("order_id").equals(command.order.value())
                && body.integer("amount_minor") == command.amount.minorUnits()
                && body.string("currency").equals(command.amount.currency())
                && body.string("payment_id").equals(command.payment.value());
        if (!matches) {
          return new Unknown("RECEIPT_MISMATCH");
        }
        ExternalRef refund = new ExternalRef(body.string("refund_id"));
        String state = body.string("status");
        if (status == 202 && state.equals("PENDING")) {
          return new Accepted(
              refund,
              jobId(body.string("job_id")),
              body.bool("cancellable"),
              Instant.parse(body.string("job_deadline")));
        }
        if (status == 200 && state.equals("COMPLETED")) {
          return new Succeeded(refund, false);
        }
        if (status == 200 && state.equals("FAILED")) {
          return new NoEffect("PROVIDER_JOB_FAILED");
        }
        if (status == 200 && state.equals("CANCELLED")) {
          return new NoEffect("PROVIDER_JOB_CANCELLED");
        }
        return new Unknown("RECEIPT_STATUS_UNEXPECTED");
      } catch (RuntimeException e) {
        return new Unknown("MALFORMED_RECEIPT");
      }
    }
    if (status == 408 || status == 425 || status == 429) {
      // Plan PHASE 7: usually answered by a gateway or rate limiter in front of the provider,
      // possibly after the provider processed the write. Never proof that nothing happened.
      return new Unknown("PROVIDER_STATUS_" + status);
    }
    if (status >= 400 && status <= 499) {
      if (status == 404) {
        return new NoEffect("NOT_FOUND");
      }
      try {
        return new NoEffect(Answer.parse(answered.body()).string("code"));
      } catch (RuntimeException e) {
        return new NoEffect("PROVIDER_REJECTED");
      }
    }
    return new Unknown("PROVIDER_STATUS_" + status);
  }

  /** Authoritative lookup of the refund made with this downstream key, if any. */
  public Receipt findByKey(TenantId tenant, DownstreamKey key) {
    RequestPath path =
        RequestPath.of("provider", "v1", "tenants")
            .id(tenant)
            .fixed("refunds")
            .fixed("by-key")
            .id(new ExternalRef(key.value()))
            .build();
    TransportResult result = transport.get(path, Answer.MAX_BYTES);
    if (!(result instanceof TransportResult.Answered answered) || answered.tooLarge()) {
      return new ReceiptUnavailable("PROVIDER_UNAVAILABLE");
    }
    if (answered.status() == 404) {
      return new ReceiptAbsent();
    }
    if (answered.status() != 200) {
      return new ReceiptUnavailable("PROVIDER_REJECTED");
    }
    try {
      Answer body = Answer.parse(answered.body());
      ExternalRef refund = new ExternalRef(body.string("refund_id"));
      return switch (body.string("status")) {
        case "COMPLETED" ->
            new ReceiptFound(
                refund,
                new ResourceId(body.string("order_id")),
                new Money(body.integer("amount_minor"), body.string("currency")),
                new ResourceId(body.string("payment_id")));
        case "PENDING" ->
            new ReceiptPending(
                refund,
                jobId(body.string("job_id")),
                body.bool("cancellable"),
                Instant.parse(body.string("job_deadline")));
        // A cancelled job (Phase 11 containment) has no effect, like a failed one.
        case "FAILED", "CANCELLED" -> new ReceiptFailed(refund);
        default -> new ReceiptUnavailable("UNKNOWN_STATUS");
      };
    } catch (RuntimeException e) {
      return new ReceiptUnavailable("MALFORMED_RESPONSE");
    }
  }

  /** A provider job id, accepted only in a bounded identifier form. */
  private static String jobId(String value) {
    if (!value.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")) {
      throw new IllegalArgumentException("job id");
    }
    return value;
  }

  private static List<ResourceId> sorted(Set<ResourceId> customers) {
    TreeSet<String> values = new TreeSet<>();
    customers.forEach(c -> values.add(c.value()));
    return values.stream().map(ResourceId::new).toList();
  }
}
