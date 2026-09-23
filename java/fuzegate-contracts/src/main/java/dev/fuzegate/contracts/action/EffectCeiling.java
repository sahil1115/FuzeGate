package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * Maximum effect an approval authorizes.
 *
 * @param maxAmount maximum money, if the action moves money
 * @param maxRecords maximum records affected
 * @param maxRecipients maximum recipients
 */
public record EffectCeiling(Optional<Money> maxAmount, long maxRecords, long maxRecipients) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("EffectCeiling", "Maximum effect authorized by an approval.")
          .optional("max_amount", Money.SCHEMA)
          .required("max_records", Types.integer(0, 1_000_000, "Maximum records."))
          .required("max_recipients", Types.integer(0, 1_000, "Maximum recipients."))
          .build();

  public EffectCeiling {
    Checks.present(maxAmount, "max_amount");
    Checks.range(maxRecords, 0, 1_000_000, "max_records");
    Checks.range(maxRecipients, 0, 1_000, "max_recipients");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .putIfPresent("max_amount", maxAmount, Money::toJson)
        .put("max_records", maxRecords)
        .put("max_recipients", maxRecipients)
        .build();
  }

  public static EffectCeiling fromFields(Fields f) {
    return new EffectCeiling(
        f.optObject("max_amount", Money::fromFields),
        f.integer("max_records"),
        f.integer("max_recipients"));
  }
}
