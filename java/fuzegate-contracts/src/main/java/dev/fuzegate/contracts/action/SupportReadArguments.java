package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.SupportField;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;
import java.util.Optional;

/**
 * Arguments for {@code support.read}: exactly one of a ticket or an order, plus a set of fields.
 *
 * @param ticketId ticket to read, or empty
 * @param orderId order to read, or empty
 * @param fields fields requested (a set; sorted by wire value)
 */
public record SupportReadArguments(
    Optional<ResourceId> ticketId, Optional<ResourceId> orderId, List<SupportField> fields)
    implements ActionArguments {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "SupportReadArguments", "Exactly one of ticket_id or order_id; fields set.")
          .optional("ticket_id", Types.identifier("Ticket identifier."))
          .optional("order_id", Types.identifier("Order identifier."))
          .required(
              "fields",
              Types.set(
                  Types.enumOf(SupportField.class, "Readable field."), 1, 8, "Fields to read."))
          .build();

  public SupportReadArguments {
    Checks.present(ticketId, "ticket_id");
    Checks.present(orderId, "order_id");
    Checks.rule(
        ticketId.isPresent() != orderId.isPresent(),
        "ticket_id",
        "exactly one of ticket_id or order_id");
    fields = Sets.ofEnums(Checks.present(fields, "fields"), "fields");
    Checks.rule(!fields.isEmpty(), "fields", "at least one field");
  }

  @Override
  public Operation operation() {
    return Operation.SUPPORT_READ;
  }

  @Override
  public JsonObject toJson() {
    return JsonObject.builder()
        .putIfPresent("ticket_id", ticketId, Wire::id)
        .putIfPresent("order_id", orderId, Wire::id)
        .put("fields", Wire.enums(fields))
        .build();
  }

  public static SupportReadArguments fromFields(Fields f) {
    return new SupportReadArguments(
        f.optString("ticket_id").map(ResourceId::new),
        f.optString("order_id").map(ResourceId::new),
        f.enums("fields", SupportField.class));
  }
}
