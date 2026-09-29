package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.TextRules;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.policy.cedar.GuardPolicies;

/**
 * One company Cedar policy in a bundle: exactly one static policy (no templates), with a declared
 * effect that the evaluator verifies.
 *
 * @param id policy id (may not use the platform guard prefix)
 * @param effect declared effect
 * @param text Cedar source of exactly one static policy
 */
public record BundlePolicy(String id, PolicyEffect effect, String text) {

  public static final int MAX_TEXT_CODE_POINTS = 8_192;

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("BundlePolicy", "One company Cedar policy.")
          .required("policy_id", Types.identifier("Policy id."))
          .required("effect", Types.enumOf(PolicyEffect.class, "Declared effect."))
          .required("text", Types.text(MAX_TEXT_CODE_POINTS, "Cedar source of one policy."))
          .build();

  public BundlePolicy {
    Checks.present(id, "policy_id");
    Checks.rule(!id.startsWith(GuardPolicies.PREFIX), "policy_id", "the guard prefix is reserved");
    Checks.present(effect, "effect");
    Checks.present(text, "text");
    TextRules.check(text, "/text");
    Checks.rule(
        text.codePointCount(0, text.length()) <= MAX_TEXT_CODE_POINTS, "text", "policy too long");
    Checks.rule(!text.isBlank(), "text", "policy text is empty");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("policy_id", id)
        .put("effect", effect.wire())
        .put("text", text)
        .build();
  }

  public static BundlePolicy fromFields(Fields f) {
    return new BundlePolicy(
        f.string("policy_id"), f.enumValue("effect", PolicyEffect.class), f.string("text"));
  }
}
