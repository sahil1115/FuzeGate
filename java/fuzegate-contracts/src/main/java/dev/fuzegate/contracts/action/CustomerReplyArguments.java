package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Identifier;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ReplyTemplate;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.TextRules;
import dev.fuzegate.contracts.schema.Types;
import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Arguments for {@code customer.reply}: a registered template and bounded plain-text slot values.
 * Recipient, channel, CC/BCC, attachments, links, HTML and headers are never caller-settable.
 *
 * @param ticketId ticket whose authoritative customer channel receives the reply
 * @param template registered template
 * @param fields template slot values (plain NFC text, at most 8 slots)
 */
public record CustomerReplyArguments(
    ResourceId ticketId, ReplyTemplate template, Map<String, String> fields)
    implements ActionArguments {

  public static final int MAX_SLOT_CODE_POINTS = 2_000;

  private static final Pattern SLOT_NAME = Types.identifierPattern(32);

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "CustomerReplyArguments",
              "Registered template plus bounded plain-text slots; recipient derived from the ticket.")
          .required("ticket_id", Types.identifier("Ticket identifier."))
          .required("template_id", Types.enumOf(ReplyTemplate.class, "Registered template."))
          .required(
              "fields",
              Types.map(
                  Types.identifier(32, "Template slot name."),
                  Types.text(MAX_SLOT_CODE_POINTS, "Plain-text slot value."),
                  8,
                  "Template slot values."))
          .build();

  public CustomerReplyArguments {
    Checks.present(ticketId, "ticket_id");
    Checks.present(template, "template_id");
    fields = Collections.unmodifiableMap(new TreeMap<>(Checks.present(fields, "fields")));
    Checks.rule(fields.size() <= 8, "fields", "at most 8 slots");
    fields.forEach(
        (slot, value) -> {
          Identifier.require(slot, SLOT_NAME, "fields");
          Checks.rule(
              value.codePointCount(0, value.length()) <= MAX_SLOT_CODE_POINTS,
              "fields",
              "slot value too long");
          TextRules.check(value, "/fields/" + slot);
        });
  }

  @Override
  public Operation operation() {
    return Operation.CUSTOMER_REPLY;
  }

  @Override
  public JsonObject toJson() {
    JsonObject.Builder slots = JsonObject.builder();
    fields.forEach((slot, value) -> slots.put(slot, new JsonString(value)));
    return JsonObject.builder()
        .put("ticket_id", ticketId.value())
        .put("template_id", template.wire())
        .put("fields", slots.build())
        .build();
  }

  public static CustomerReplyArguments fromFields(Fields f) {
    return new CustomerReplyArguments(
        new ResourceId(f.string("ticket_id")),
        f.enumValue("template_id", ReplyTemplate.class),
        f.stringMap("fields"));
  }
}
