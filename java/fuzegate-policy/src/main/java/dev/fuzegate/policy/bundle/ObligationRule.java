package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;
import java.util.Optional;

/**
 * Signed obligation metadata for one operation (Cedar returns only allow/deny). A rule without a
 * minimum amount is the operation's base rule, which every registered operation must have: a bundle
 * without one fails closed with OBLIGATIONS_MISSING. A rule with a minimum amount applies at or
 * above it, in the same currency only. Rules only add obligations; the strongest tier per
 * obligation type applies.
 *
 * @param id rule id
 * @param operation operation it applies to
 * @param minAmount applies at or above this amount, if present
 * @param obligations obligations it adds (empty for an automatic base rule)
 */
public record ObligationRule(
    String id, Operation operation, Optional<Money> minAmount, List<Obligation> obligations) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ObligationRule", "Signed obligation metadata for one operation.")
          .required("rule_id", Types.identifier("Rule id."))
          .required("operation", Types.enumOf(Operation.class, "Operation."))
          .optional("min_amount", Money.SCHEMA)
          .required("obligations", Types.set(Obligation.SCHEMA, 0, 8, "Obligations added."))
          .build();

  public ObligationRule {
    Checks.present(id, "rule_id");
    Checks.present(operation, "operation");
    Checks.present(minAmount, "min_amount");
    obligations =
        Sets.sortedUnique(
            Checks.present(obligations, "obligations"), o -> o.type().wire(), "obligations");
    for (Obligation obligation : obligations) {
      Checks.rule(
          obligation.type() != ObligationType.EXACT_ACTION_APPROVAL
              || obligation.tier() != ApprovalTier.AUTOMATIC,
          "obligations",
          "an exact-action approval needs a non-automatic tier");
    }
  }

  public boolean isBaseRule() {
    return minAmount.isEmpty();
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("rule_id", id)
        .put("operation", operation.wire())
        .putIfPresent("min_amount", minAmount, Money::toJson)
        .put("obligations", Wire.objects(obligations, Obligation::toJson))
        .build();
  }

  public static ObligationRule fromFields(Fields f) {
    return new ObligationRule(
        f.string("rule_id"),
        f.enumValue("operation", Operation.class),
        f.optObject("min_amount", Money::fromFields),
        f.objects("obligations", Obligation::fromFields));
  }
}
