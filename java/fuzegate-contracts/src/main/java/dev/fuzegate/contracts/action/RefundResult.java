package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * The released result of a refund.create action (Phase 10): the provider's reference and the amount
 * refunded, and nothing else. It is shown to the agent only while the response is RELEASED and the
 * caller still passes the current release rules; it never carries a grant, credential or provider
 * body.
 *
 * @param refundReference the provider's refund reference
 * @param amount amount refunded
 */
public record RefundResult(ExternalRef refundReference, Money amount) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("RefundResult", "Released result of a refund.")
          .required("refund_reference", Types.identifier("Provider refund reference."))
          .required("amount", Money.SCHEMA)
          .build();

  public RefundResult {
    Checks.present(refundReference, "refund_reference");
    Checks.present(amount, "amount");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("refund_reference", refundReference.value())
        .put("amount", amount.toJson())
        .build();
  }

  public static RefundResult fromFields(Fields f) {
    return new RefundResult(
        new ExternalRef(f.string("refund_reference")), f.object("amount", Money::fromFields));
  }
}
