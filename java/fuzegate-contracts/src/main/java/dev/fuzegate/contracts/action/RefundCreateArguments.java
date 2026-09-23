package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * Arguments for {@code refund.create}. The recipient is never an argument: refunds always go to the
 * order's original payment instrument, resolved from the trusted provider.
 *
 * @param orderId order to refund
 * @param amount positive amount in the order currency (checked at resolution)
 * @param reason refund reason code
 */
public record RefundCreateArguments(ResourceId orderId, Money amount, RefundReason reason)
    implements ActionArguments {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "RefundCreateArguments",
              "Refund an order to its original payment instrument; no recipient argument exists.")
          .required("order_id", Types.identifier("Order identifier."))
          .required("amount", Money.SCHEMA)
          .required("reason_code", Types.enumOf(RefundReason.class, "Refund reason."))
          .build();

  public RefundCreateArguments {
    Checks.present(orderId, "order_id");
    Checks.present(amount, "amount");
    Checks.present(reason, "reason_code");
    Checks.rule(amount.minorUnits() > 0, "amount", "refund amount must be positive");
  }

  @Override
  public Operation operation() {
    return Operation.REFUND_CREATE;
  }

  @Override
  public JsonObject toJson() {
    return JsonObject.builder()
        .put("order_id", orderId.value())
        .put("amount", amount.toJson())
        .put("reason_code", reason.wire())
        .build();
  }

  public static RefundCreateArguments fromFields(Fields f) {
    return new RefundCreateArguments(
        new ResourceId(f.string("order_id")),
        f.object("amount", Money::fromFields),
        f.enumValue("reason_code", RefundReason.class));
  }
}
