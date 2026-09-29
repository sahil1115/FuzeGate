package dev.fuzegate.contracts.read;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.TextRules;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Sanitized, bounded result of one support.read, produced by the executor's adapter. Everything
 * originating from the protected system is labelled untrusted content: ticket text can contain
 * instructions aimed at the agent, and it never becomes authority. Every text value satisfies
 * {@link TextRules} (NFC, no control, bidi or zero-width characters).
 *
 * @param resourceKind TICKET or ORDER
 * @param resourceId resource read
 * @param ticketSummary ticket summary, if requested
 * @param ticketMessages ticket messages, if requested
 * @param orderStatus order status, if requested
 * @param orderItems order items, if requested
 * @param refundableRemaining refundable remaining amount, if requested
 * @param customerDisplayName customer display name, if requested
 * @param customerDisplayNameRef typed reference to the display name, if requested (Phase 12)
 * @param paymentInstrumentRef typed reference to the order's payment instrument, if requested
 */
public record SupportReadData(
    ResourceKind resourceKind,
    ResourceId resourceId,
    Optional<String> ticketSummary,
    Optional<List<String>> ticketMessages,
    Optional<String> orderStatus,
    Optional<List<String>> orderItems,
    Optional<Money> refundableRemaining,
    Optional<String> customerDisplayName,
    Optional<String> customerDisplayNameRef,
    Optional<String> paymentInstrumentRef) {

  public static final String SCHEMA_VERSION = "fuzegate.support-read-data.v1";
  public static final String CONTENT_LABEL = "UNTRUSTED_CONTENT";

  /** The support.read output bound from the pilot schema: 32 KiB. */
  public static final int MAX_BYTES = 32 * 1024;

  public static final int MAX_TEXT_CODE_POINTS = 4_000;

  /** The grammar of a PII reference handle (tenant- and run-bound; never a raw value). */
  public static final Pattern PII_REFERENCE = Pattern.compile("pii_[a-z2-7]{26}");

  public static final int MAX_LIST_ITEMS = 50;
  public static final ParseLimits LIMITS = new ParseLimits(MAX_BYTES, 4, MAX_TEXT_CODE_POINTS, 64);

  public static final List<DataClass> DATA_CLASSES =
      List.of(DataClass.CUSTOMER_PII, DataClass.SUPPORT_CONTENT, DataClass.UNTRUSTED_CONTENT);

  private static final ObjectSpec FIELDS_SCHEMA =
      ObjectSpec.builder("SupportReadFields", "Requested fields; absent when not requested.")
          .optional("ticket_summary", Types.text(MAX_TEXT_CODE_POINTS, "Ticket summary."))
          .optional(
              "ticket_messages",
              Types.list(
                  Types.text(MAX_TEXT_CODE_POINTS, "Message."), 0, MAX_LIST_ITEMS, "Messages."))
          .optional("order_status", Types.text(64, "Order status."))
          .optional(
              "order_items",
              Types.list(Types.text(256, "Item."), 0, MAX_LIST_ITEMS, "Order items."))
          .optional("refundable_remaining", Money.SCHEMA)
          .optional("customer_display_name", Types.text(256, "Customer display name."))
          .optional(
              "customer_display_name_ref",
              Types.identifier(30, "Typed reference to the customer display name."))
          .optional(
              "payment_instrument_ref",
              Types.identifier(30, "Typed reference to the order's payment instrument."))
          .build();

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("SupportReadData", "Sanitized support.read result (untrusted content).")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Result version."))
          .required(
              "resource_kind",
              Types.enumSubset("Resource kind.", List.of(ResourceKind.TICKET, ResourceKind.ORDER)))
          .required("resource_id", Types.identifier("Resource id."))
          .required("content_label", Types.constant(CONTENT_LABEL, "Content provenance label."))
          .required(
              "data_classes",
              Types.set(Types.enumOf(DataClass.class, "Data class."), 1, 8, "Data classes."))
          .required("fields", FIELDS_SCHEMA)
          .build();

  public SupportReadData {
    Checks.present(resourceKind, "resource_kind");
    Checks.present(resourceId, "resource_id");
    ticketSummary = checkedText(ticketSummary, "/fields/ticket_summary");
    ticketMessages = checkedList(ticketMessages, "/fields/ticket_messages");
    orderStatus = checkedText(orderStatus, "/fields/order_status");
    orderItems = checkedList(orderItems, "/fields/order_items");
    Checks.present(refundableRemaining, "refundable_remaining");
    customerDisplayName = checkedText(customerDisplayName, "/fields/customer_display_name");
    checkedReference(customerDisplayNameRef, "/fields/customer_display_name_ref");
    checkedReference(paymentInstrumentRef, "/fields/payment_instrument_ref");
  }

  /** The Phase 3 shape: no typed references. */
  public SupportReadData(
      ResourceKind resourceKind,
      ResourceId resourceId,
      Optional<String> ticketSummary,
      Optional<List<String>> ticketMessages,
      Optional<String> orderStatus,
      Optional<List<String>> orderItems,
      Optional<Money> refundableRemaining,
      Optional<String> customerDisplayName) {
    this(
        resourceKind,
        resourceId,
        ticketSummary,
        ticketMessages,
        orderStatus,
        orderItems,
        refundableRemaining,
        customerDisplayName,
        Optional.empty(),
        Optional.empty());
  }

  private static void checkedReference(Optional<String> value, String path) {
    Checks.present(value, path);
    value.ifPresent(v -> Checks.rule(PII_REFERENCE.matcher(v).matches(), path, "reference format"));
  }

  private static Optional<String> checkedText(Optional<String> value, String path) {
    Checks.present(value, path);
    value.ifPresent(v -> TextRules.check(v, path));
    return value;
  }

  private static Optional<List<String>> checkedList(Optional<List<String>> value, String path) {
    Checks.present(value, path);
    value.ifPresent(list -> list.forEach(v -> TextRules.check(v, path)));
    return value.map(List::copyOf);
  }

  public JsonObject toJson() {
    JsonObject fields =
        JsonObject.builder()
            .putIfPresent("ticket_summary", ticketSummary, JsonString::new)
            .putIfPresent("ticket_messages", ticketMessages, SupportReadData::texts)
            .putIfPresent("order_status", orderStatus, JsonString::new)
            .putIfPresent("order_items", orderItems, SupportReadData::texts)
            .putIfPresent("refundable_remaining", refundableRemaining, Money::toJson)
            .putIfPresent("customer_display_name", customerDisplayName, JsonString::new)
            .putIfPresent("customer_display_name_ref", customerDisplayNameRef, JsonString::new)
            .putIfPresent("payment_instrument_ref", paymentInstrumentRef, JsonString::new)
            .build();
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("resource_kind", resourceKind.wire())
        .put("resource_id", resourceId.value())
        .put("content_label", CONTENT_LABEL)
        .put("data_classes", Wire.enums(DATA_CLASSES))
        .put("fields", fields)
        .build();
  }

  private static JsonValue texts(List<String> values) {
    return new JsonArray(values.stream().<JsonValue>map(JsonString::new).toList());
  }

  /** Strictly parses a result received from the executor. */
  public static SupportReadData parse(byte[] document) {
    return Contracts.parse(document, LIMITS, SCHEMA, SupportReadData::fromFields);
  }

  public static SupportReadData fromFields(Fields f) {
    return f.object(
        "fields",
        fields ->
            new SupportReadData(
                f.enumValue("resource_kind", ResourceKind.class),
                new ResourceId(f.string("resource_id")),
                fields.optString("ticket_summary"),
                fields.has("ticket_messages")
                    ? Optional.of(fields.strings("ticket_messages"))
                    : Optional.empty(),
                fields.optString("order_status"),
                fields.has("order_items")
                    ? Optional.of(fields.strings("order_items"))
                    : Optional.empty(),
                fields.optObject("refundable_remaining", Money::fromFields),
                fields.optString("customer_display_name"),
                fields.optString("customer_display_name_ref"),
                fields.optString("payment_instrument_ref")));
  }
}
