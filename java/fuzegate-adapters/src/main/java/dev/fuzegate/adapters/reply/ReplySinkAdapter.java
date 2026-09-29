package dev.fuzegate.adapters.reply;

import dev.fuzegate.adapters.payments.Answer;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.ProtocolHeader;
import dev.fuzegate.adapters.transport.RequestPath;
import dev.fuzegate.adapters.transport.TransportResult;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.domain.adapter.AdapterSupport;
import dev.fuzegate.domain.adapter.ReplyDeclarations;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import dev.fuzegate.domain.idempotency.IdempotencyRecords;
import dev.fuzegate.domain.idempotency.SendBinding;
import dev.fuzegate.domain.idempotency.SendRejection;
import dev.fuzegate.domain.release.ReplyRenderer;
import dev.fuzegate.domain.release.ResolvedReply;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The synthetic customer-reply sink adapter (Phase 12). It can read one ticket's reply facts, read
 * one order's owner and payment instrument, send one buffered plain-text message to a ticket, and
 * look a message up by key. It cannot name a recipient address, a channel, a subject, headers,
 * attachments or a URL: the provider delivers to the ticket's own customer through that customer's
 * registered channel, and refuses when the recipient or a bound version no longer matches.
 *
 * <p>{@link #send} is the only write. As for refunds, it takes the trusted resolved action and its
 * own resolution, reads the committed idempotency record itself and sends only under that record's
 * key; the message must already be rendered and checked (the caller holds the complete buffer).
 */
public final class ReplySinkAdapter {

  public static final AdapterId ADAPTER = ReplyDeclarations.ADAPTER;

  public static final AdapterSupport SUPPORT = ReplyDeclarations.SUPPORT;

  /**
   * One ticket's reply facts as the provider states them.
   *
   * @param tenant tenant
   * @param ticket ticket
   * @param customer the ticket's customer
   * @param ticketVersion the ticket's version
   * @param customerVersion the customer's contact-record version
   * @param channel the customer's registered channel kind
   * @param displayName the customer's display name (untrusted; only ever used to render a reference
   *     the release path resolved)
   */
  public record TicketFacts(
      TenantId tenant,
      ResourceId ticket,
      ResourceId customer,
      String ticketVersion,
      String customerVersion,
      String channel,
      String displayName) {
    /** Never prints the display name. */
    @Override
    public String toString() {
      return "TicketFacts[" + ticket.value() + ", " + customer.value() + "]";
    }
  }

  /**
   * One order's owner and payment instrument as the provider states them.
   *
   * @param order order
   * @param customer owning customer
   * @param instrument payment instrument reference (untrusted; only rendered for a declassified
   *     reference)
   */
  public record OrderFacts(
      ResourceId order, ResourceId customer, String instrument, String version) {
    @Override
    public String toString() {
      return "OrderFacts[" + order.value() + ", " + customer.value() + "]";
    }
  }

  /** A read outcome. */
  public sealed interface Read<T> permits Found, NotFound, Failed {}

  /**
   * Found.
   *
   * @param value the facts
   * @param <T> facts type
   */
  public record Found<T>(T value) implements Read<T> {}

  /**
   * No such resource for this tenant among these customers.
   *
   * @param <T> facts type
   */
  public record NotFound<T>() implements Read<T> {}

  /**
   * The read failed closed.
   *
   * @param reason stable reason code
   * @param <T> facts type
   */
  public record Failed<T>(String reason) implements Read<T> {}

  /** Send outcome, classified conservatively. */
  public sealed interface Outcome permits Refused, Delivered, NoEffect, Unknown {}

  /**
   * FuzeGate refused to send: the sink was not contacted.
   *
   * @param reason why the committed record or the resolution does not authorize this send
   */
  public record Refused(SendRejection reason) implements Outcome {}

  /**
   * The sink confirmed delivery of exactly this message size to this ticket.
   *
   * @param reply the sink's reference
   * @param bytes bytes delivered
   * @param replayed the sink replayed an earlier delivery for the same key and body
   */
  public record Delivered(ExternalRef reply, long bytes, boolean replayed) implements Outcome {}

  /**
   * Definitely nothing delivered by this request.
   *
   * @param reason stable reason code
   */
  public record NoEffect(String reason) implements Outcome {}

  /**
   * The message may or may not have been delivered: reconcile by key, never resend with a new key.
   *
   * @param reason stable reason code
   */
  public record Unknown(String reason) implements Outcome {}

  /** Lookup outcome. */
  public sealed interface Receipt permits ReceiptFound, ReceiptAbsent, ReceiptUnavailable {}

  /**
   * The sink holds a reply for the key.
   *
   * @param reply the sink's reference
   * @param ticket the ticket
   * @param bytes bytes delivered
   */
  public record ReceiptFound(ExternalRef reply, ResourceId ticket, long bytes) implements Receipt {}

  /** The sink holds nothing for the key. */
  public record ReceiptAbsent() implements Receipt {}

  /**
   * The sink could not be asked.
   *
   * @param reason stable reason code
   */
  public record ReceiptUnavailable(String reason) implements Receipt {}

  private final ConstrainedTransport transport;
  private final RegisteredDestination destination;
  private final IdempotencyRecords records;

  public ReplySinkAdapter(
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

  /** The ticket's reply facts, restricted to the given customers by the provider itself. */
  public Read<TicketFacts> ticket(TenantId tenant, ResourceId ticket, Set<ResourceId> customers) {
    RequestPath path =
        RequestPath.of("provider", "v1", "tenants")
            .id(tenant)
            .fixed("tickets")
            .id(ticket)
            .query("customers", sorted(customers))
            .build();
    TransportResult result = transport.get(path, Answer.MAX_TICKET_BYTES);
    if (!(result instanceof TransportResult.Answered answered)) {
      return new Failed<>("PROVIDER_UNAVAILABLE");
    }
    if (answered.status() == 404) {
      return new NotFound<>();
    }
    if (answered.status() != 200 || answered.tooLarge()) {
      return new Failed<>(answered.tooLarge() ? "RESPONSE_TOO_LARGE" : "PROVIDER_REJECTED");
    }
    try {
      Answer body = Answer.parseTicket(answered.body());
      return new Found<>(
          new TicketFacts(
              new TenantId(body.string("tenant_id")),
              new ResourceId(body.string("ticket_id")),
              new ResourceId(body.string("customer_id")),
              body.string("version"),
              body.string("customer_version"),
              body.string("reply_channel"),
              body.string("customer_display_name")));
    } catch (RuntimeException e) {
      return new Failed<>("MALFORMED_RESPONSE");
    }
  }

  /** The order's owner and payment instrument, restricted to the given customers. */
  public Read<OrderFacts> order(TenantId tenant, ResourceId order, Set<ResourceId> customers) {
    RequestPath path =
        RequestPath.of("provider", "v1", "tenants")
            .id(tenant)
            .fixed("orders")
            .id(order)
            .query("customers", sorted(customers))
            .build();
    TransportResult result = transport.get(path, Answer.MAX_BYTES);
    if (!(result instanceof TransportResult.Answered answered)) {
      return new Failed<>("PROVIDER_UNAVAILABLE");
    }
    if (answered.status() == 404) {
      return new NotFound<>();
    }
    if (answered.status() != 200 || answered.tooLarge()) {
      return new Failed<>("PROVIDER_REJECTED");
    }
    try {
      Answer body = Answer.parse(answered.body());
      if (!body.string("tenant_id").equals(tenant.value())
          || !body.string("order_id").equals(order.value())) {
        return new Failed<>("TARGET_MISMATCH");
      }
      return new Found<>(
          new OrderFacts(
              order,
              new ResourceId(body.string("customer_id")),
              body.object("payment").string("instrument"),
              body.string("version")));
    } catch (RuntimeException e) {
      return new Failed<>("MALFORMED_RESPONSE");
    }
  }

  /**
   * Sends one buffered message (see the class comment). Nothing is sent unless {@code reply} is the
   * resolution of {@code action} through this sink and the committed idempotency record of the
   * action's scope binds this action, its canonical request and an open resend window.
   */
  public Outcome send(
      ResolvedAction action,
      ResolvedReply reply,
      ReplyRenderer.Rendered message,
      Optional<Instant> deadline) {
    if (!reply.matches(action)
        || !reply.destination().id().equals(destination.id())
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
    DownstreamKey key = committed.orElseThrow().record().downstreamKey();
    RequestPath path =
        RequestPath.of("provider", "v1", "tenants")
            .id(reply.tenant())
            .fixed("tickets")
            .id(reply.ticket())
            .fixed("replies")
            .query("recipient", reply.recipient())
            .query("recipient_version", new ExternalRef(reply.recipientVersion()))
            .build();
    Map<ProtocolHeader, String> headers = new EnumMap<>(ProtocolHeader.class);
    headers.put(ProtocolHeader.IDEMPOTENCY_KEY, key.value());
    headers.put(ProtocolHeader.IF_MATCH, "\"" + reply.ticketVersion() + "\"");
    deadline.ifPresent(
        d ->
            headers.put(
                ProtocolHeader.REQUEST_DEADLINE, d.truncatedTo(ChronoUnit.MILLIS).toString()));
    byte[] body = message.bytes();
    TransportResult result = transport.postText(path, headers, body, Answer.MAX_BYTES);
    return switch (result) {
      case TransportResult.NotSent notSent -> new NoEffect("NOT_SENT_" + notSent.reason());
      case TransportResult.Uncertain uncertain -> new Unknown(uncertain.reason());
      case TransportResult.Redirected _ -> new Unknown("REDIRECT_REFUSED");
      case TransportResult.Answered answered -> classify(reply, body.length, answered);
    };
  }

  private static Outcome classify(ResolvedReply reply, int size, TransportResult.Answered a) {
    int status = a.status();
    if ((status == 200 || status == 201) && !a.tooLarge()) {
      try {
        Answer body = Answer.parse(a.body());
        if (!body.string("ticket_id").equals(reply.ticket().value())
            || body.integer("bytes") != size) {
          return new Unknown("RECEIPT_MISMATCH");
        }
        return new Delivered(
            new ExternalRef(body.string("reply_id")), body.integer("bytes"), status == 200);
      } catch (RuntimeException e) {
        return new Unknown("MALFORMED_RECEIPT");
      }
    }
    if (status >= 400 && status <= 499) {
      try {
        return new NoEffect(Answer.parse(a.body()).string("code"));
      } catch (RuntimeException e) {
        return new NoEffect("PROVIDER_REJECTED");
      }
    }
    return new Unknown("PROVIDER_STATUS_" + status);
  }

  /** Authoritative lookup of the reply sent with this downstream key, if any. */
  public Receipt findByKey(TenantId tenant, DownstreamKey key) {
    RequestPath path =
        RequestPath.of("provider", "v1", "tenants")
            .id(tenant)
            .fixed("replies")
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
      return new ReceiptFound(
          new ExternalRef(body.string("reply_id")),
          new ResourceId(body.string("ticket_id")),
          body.integer("bytes"));
    } catch (RuntimeException e) {
      return new ReceiptUnavailable("MALFORMED_RESPONSE");
    }
  }

  private static List<ResourceId> sorted(Set<ResourceId> ids) {
    return ids.stream().sorted(Comparator.comparing(ResourceId::value)).toList();
  }
}
