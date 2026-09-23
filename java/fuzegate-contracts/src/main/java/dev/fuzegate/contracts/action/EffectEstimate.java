package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * Trusted upper bound of an action's effect, computed during resolution.
 *
 * @param maxAmount maximum money moved, if any
 * @param maxRecords maximum records affected
 * @param maxRecipients maximum recipients
 * @param maxBytes maximum bytes released or sent
 * @param reversibility whether the effect can be reversed
 * @param durableSideEffects whether the effect persists outside FuzeGate
 */
public record EffectEstimate(
    Optional<Money> maxAmount,
    long maxRecords,
    long maxRecipients,
    long maxBytes,
    Reversibility reversibility,
    boolean durableSideEffects) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("EffectEstimate", "Trusted upper bound of an action's effect.")
          .optional("max_amount", Money.SCHEMA)
          .required("max_records", Types.integer(0, 1_000_000, "Maximum records affected."))
          .required("max_recipients", Types.integer(0, 1_000, "Maximum recipients."))
          .required("max_bytes", Types.integer(0, 1_073_741_824L, "Maximum bytes."))
          .required("reversibility", Types.enumOf(Reversibility.class, "Reversibility."))
          .required("durable_side_effects", Types.bool("Whether the effect persists."))
          .build();

  public EffectEstimate {
    Checks.present(maxAmount, "max_amount");
    Checks.range(maxRecords, 0, 1_000_000, "max_records");
    Checks.range(maxRecipients, 0, 1_000, "max_recipients");
    Checks.range(maxBytes, 0, 1_073_741_824L, "max_bytes");
    Checks.present(reversibility, "reversibility");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .putIfPresent("max_amount", maxAmount, Money::toJson)
        .put("max_records", maxRecords)
        .put("max_recipients", maxRecipients)
        .put("max_bytes", maxBytes)
        .put("reversibility", reversibility.wire())
        .put("durable_side_effects", durableSideEffects)
        .build();
  }

  public static EffectEstimate fromFields(Fields f) {
    return new EffectEstimate(
        f.optObject("max_amount", Money::fromFields),
        f.integer("max_records"),
        f.integer("max_recipients"),
        f.integer("max_bytes"),
        f.enumValue("reversibility", Reversibility.class),
        f.bool("durable_side_effects"));
  }
}
