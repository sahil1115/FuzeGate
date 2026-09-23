package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * A FuzeGate obligation attached to a decision (Cedar itself only allows or denies).
 *
 * @param type obligation type
 * @param tier approval tier the obligation requires
 */
public record Obligation(ObligationType type, ApprovalTier tier) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("Obligation", "FuzeGate obligation (signed obligation metadata, Phase 4).")
          .required("type", Types.enumOf(ObligationType.class, "Obligation type."))
          .required("approval_tier", Types.enumOf(ApprovalTier.class, "Required approval tier."))
          .build();

  public Obligation {
    Checks.present(type, "type");
    Checks.present(tier, "approval_tier");
  }

  public JsonObject toJson() {
    return JsonObject.builder().put("type", type.wire()).put("approval_tier", tier.wire()).build();
  }

  public static Obligation fromFields(Fields f) {
    return new Obligation(
        f.enumValue("type", ObligationType.class),
        f.enumValue("approval_tier", ApprovalTier.class));
  }
}
