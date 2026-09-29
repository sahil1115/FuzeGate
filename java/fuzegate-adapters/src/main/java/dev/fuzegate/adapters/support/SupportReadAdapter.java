package dev.fuzegate.adapters.support;

import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.RequestPath;
import dev.fuzegate.adapters.transport.TransportResult;
import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.SupportField;
import dev.fuzegate.contracts.read.SupportReadData;
import dev.fuzegate.contracts.read.SupportReadEnvelope;
import dev.fuzegate.domain.adapter.AdapterSupport;
import dev.fuzegate.domain.budget.CostDeclaration;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * The narrow support.read adapter (Phase 3). It can read exactly one ticket or order of one tenant,
 * restricted to the customers the task names, and nothing else: no search, no query language, no
 * caller-chosen URL. It re-checks ownership in the provider's answer, rejects oversized answers
 * instead of truncating them silently, returns only the requested fields and sanitizes all text.
 * Since Phase 5 it runs over the {@link ConstrainedTransport}.
 */
public final class SupportReadAdapter {

  public static final AdapterId ADAPTER = new AdapterId("support-desk");

  /**
   * Declared semantics: read-only, one record per call, nothing to make conditional or idempotent
   * (the narrower supported semantic of a read).
   */
  public static final AdapterSupport SUPPORT =
      new AdapterSupport(
          ADAPTER,
          Operation.SUPPORT_READ,
          AdapterSupport.ConditionalWrite.NONE,
          AdapterSupport.Idempotency.NONE,
          Optional.empty(),
          AdapterSupport.Receipts.NONE,
          AdapterSupport.Lookup.NONE,
          AdapterSupport.Cancellation.NONE,
          new AdapterSupport.EffectLimit(Optional.empty(), 1),
          true);

  /** Reads spend nothing (reviewed with this code, ADR-0011). */
  public static final CostDeclaration COST =
      new CostDeclaration(
          ADAPTER, Operation.SUPPORT_READ, CostDeclaration.CostBasis.NO_COST, Duration.ZERO);

  /** Raw provider responses above this are refused (fail closed), matching the output bound. */
  static final int MAX_PROVIDER_BYTES = SupportReadData.MAX_BYTES;

  private static final ParseLimits PROVIDER_LIMITS =
      new ParseLimits(MAX_PROVIDER_BYTES, 4, MAX_PROVIDER_BYTES, 256);

  /** Outcome of one read. */
  public sealed interface Outcome permits Served, NotFound, Failed {}

  /**
   * The resource was read and sanitized.
   *
   * @param data bounded, sanitized, untrusted-labelled data
   */
  public record Served(SupportReadData data) implements Outcome {}

  /** No such resource for this tenant and these customers (existence is never disclosed). */
  public record NotFound() implements Outcome {}

  /**
   * The read failed closed.
   *
   * @param reason stable reason code
   */
  public record Failed(String reason) implements Outcome {}

  /**
   * Issues a typed reference for a value the read does not return raw (Phase 12). The executor's
   * implementation records the handle, bound to the read's tenant, run and task; a failure throws
   * and the read fails closed.
   */
  @FunctionalInterface
  public interface ReferenceIssuer {
    /**
     * Issues a handle.
     *
     * @param field the referenced field's wire name ({@code customer.display_name} or {@code
     *     order.payment_instrument})
     * @param subject the customer the value concerns (the provider-confirmed owner)
     * @param sourceKind the resource the value is read from
     * @param sourceId its id
     */
    String issue(String field, ResourceId subject, ResourceKind sourceKind, ResourceId sourceId);

    /** No issuer: a read that asks for a reference fails closed. */
    ReferenceIssuer NONE =
        (field, subject, kind, id) -> {
          throw new IllegalStateException("no reference issuer");
        };
  }

  private final ConstrainedTransport transport;

  /**
   * Creates the adapter.
   *
   * @param transport constrained transport to the support system's one approved destination
   */
  public SupportReadAdapter(ConstrainedTransport transport) {
    this.transport = transport;
  }

  public Outcome read(SupportReadEnvelope request) {
    return read(request, ReferenceIssuer.NONE);
  }

  /** Reads, issuing typed references for requested {@code _ref} fields. */
  public Outcome read(SupportReadEnvelope request, ReferenceIssuer issuer) {
    RequestPath path =
        RequestPath.of("provider", "v1", "tenants")
            .id(request.tenant())
            .fixed(request.resourceKind() == ResourceKind.TICKET ? "tickets" : "orders")
            .id(request.resourceId())
            .query("customers", request.allowedCustomers())
            .build();
    TransportResult result = transport.get(path, MAX_PROVIDER_BYTES);
    if (result instanceof TransportResult.NotSent notSent && notSent.destinationRejected()) {
      return new Failed("DESTINATION_REJECTED");
    }
    if (!(result instanceof TransportResult.Answered response)) {
      return new Failed(
          result instanceof TransportResult.Redirected
              ? "PROVIDER_REJECTED"
              : "PROVIDER_UNAVAILABLE");
    }
    if (response.status() == 404) {
      return new NotFound();
    }
    if (response.status() != 200) {
      return new Failed("PROVIDER_REJECTED");
    }
    if (response.tooLarge()) {
      return new Failed("RESPONSE_TOO_LARGE");
    }
    try {
      JsonObject body = StrictJsonParser.parseObject(response.body(), PROVIDER_LIMITS);
      if (!owned(body, request)) {
        return new Failed("OWNERSHIP_MISMATCH");
      }
      SupportReadData data;
      try {
        data = project(body, request, issuer);
      } catch (IllegalStateException e) {
        return new Failed("REFERENCE_UNAVAILABLE");
      }
      if (CanonicalJson.bytes(data.toJson()).length > SupportReadData.MAX_BYTES) {
        return new Failed("RESPONSE_TOO_LARGE");
      }
      return new Served(data);
    } catch (ContractViolation | IllegalArgumentException | ClassCastException e) {
      return new Failed("MALFORMED_RESPONSE");
    }
  }

  /** The answer must be for exactly this tenant and resource and one of the allowed customers. */
  private static boolean owned(JsonObject body, SupportReadEnvelope request) {
    String idMember = request.resourceKind() == ResourceKind.TICKET ? "ticket_id" : "order_id";
    Optional<String> tenant = string(body, "tenant_id");
    Optional<String> id = string(body, idMember);
    Optional<String> customer = string(body, "customer_id");
    return tenant.equals(Optional.of(request.tenant().value()))
        && id.equals(Optional.of(request.resourceId().value()))
        && customer.isPresent()
        && request.allowedCustomers().contains(new ResourceId(customer.get()));
  }

  private static SupportReadData project(
      JsonObject body, SupportReadEnvelope request, ReferenceIssuer issuer) {
    List<SupportField> fields = request.fields();
    boolean ticket = request.resourceKind() == ResourceKind.TICKET;
    // The provider-confirmed owner (checked against the allowed customers by owned()).
    ResourceId owner = new ResourceId(string(body, "customer_id").orElseThrow());
    int max = SupportReadData.MAX_TEXT_CODE_POINTS;
    return new SupportReadData(
        request.resourceKind(),
        request.resourceId(),
        ticket && fields.contains(SupportField.TICKET_SUMMARY)
            ? string(body, "summary").map(s -> Sanitizer.text(s, max))
            : Optional.empty(),
        ticket && fields.contains(SupportField.TICKET_MESSAGES)
            ? strings(body, "messages", max)
            : Optional.empty(),
        !ticket && fields.contains(SupportField.ORDER_STATUS)
            ? string(body, "status").map(s -> Sanitizer.text(s, 64))
            : Optional.empty(),
        !ticket && fields.contains(SupportField.ORDER_ITEMS)
            ? strings(body, "items", 256)
            : Optional.empty(),
        !ticket && fields.contains(SupportField.ORDER_REFUNDABLE_REMAINING)
            ? money(body, "refundable_remaining")
            : Optional.empty(),
        fields.contains(SupportField.CUSTOMER_DISPLAY_NAME)
            ? string(body, "customer_display_name").map(s -> Sanitizer.text(s, 256))
            : Optional.empty(),
        fields.contains(SupportField.CUSTOMER_DISPLAY_NAME_REF)
            ? Optional.of(
                issuer.issue("customer.display_name", owner, ResourceKind.CUSTOMER, owner))
            : Optional.empty(),
        !ticket && fields.contains(SupportField.ORDER_PAYMENT_INSTRUMENT_REF)
            ? Optional.of(
                issuer.issue(
                    "order.payment_instrument", owner, ResourceKind.ORDER, request.resourceId()))
            : Optional.empty());
  }

  private static Optional<String> string(JsonObject body, String name) {
    return body.get(name).map(v -> ((JsonString) v).value());
  }

  private static Optional<List<String>> strings(JsonObject body, String name, int max) {
    Optional<JsonValue> value = body.get(name);
    if (value.isEmpty()) {
      return Optional.empty();
    }
    List<JsonValue> items = ((JsonArray) value.get()).items();
    if (items.size() > SupportReadData.MAX_LIST_ITEMS) {
      throw new IllegalArgumentException("too many items");
    }
    List<String> out = new ArrayList<>();
    for (JsonValue item : items) {
      out.add(Sanitizer.text(((JsonString) item).value(), max));
    }
    return Optional.of(out);
  }

  private static Optional<Money> money(JsonObject body, String name) {
    return body.get(name)
        .map(
            v -> {
              JsonObject m = (JsonObject) v;
              long minor = ((JsonInteger) m.get("minor_units").orElseThrow()).value();
              String currency = ((JsonString) m.get("currency").orElseThrow()).value();
              return new Money(minor, currency);
            });
  }
}
