package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DecisionId;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Instant;
import java.util.List;

/**
 * TRUSTED policy decision for one resolved action under one policy/risk/task state.
 *
 * @param id decision id
 * @param actionId action decided
 * @param actionDigest digest of the action decided
 * @param tenant tenant
 * @param task Task Contract version evaluated
 * @param lifecycleGeneration task lifecycle generation evaluated
 * @param outcome ALLOW, DENY or REQUIRE_APPROVAL
 * @param reasonCodes stable internal reason codes (a set)
 * @param obligations obligations (a set by type); empty for DENY
 * @param policy policy bundle and obligation revision
 * @param riskRevision trusted risk-signal revision
 * @param evaluatedAt evaluation time
 */
public record Decision(
    DecisionId id,
    ActionId actionId,
    Digest actionDigest,
    TenantId tenant,
    TaskBindingRef task,
    long lifecycleGeneration,
    DecisionOutcome outcome,
    List<String> reasonCodes,
    List<Obligation> obligations,
    PolicyRef policy,
    long riskRevision,
    Instant evaluatedAt) {

  public static final String SCHEMA_VERSION = "fuzegate.decision.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("Decision", "TRUSTED policy decision (Cedar allow/deny + obligations).")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("decision_id", Types.identifier("Decision id."))
          .required("action_id", Types.identifier("Action id."))
          .required("action_digest", Types.digest("Action digest."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("task", TaskBindingRef.SCHEMA)
          .required("lifecycle_generation", Types.integer(1, Types.MAX_SAFE, "Task generation."))
          .required("outcome", Types.enumOf(DecisionOutcome.class, "Outcome."))
          .required(
              "reason_codes",
              Types.set(Types.reasonCode("Stable reason code."), 1, 32, "Reason codes."))
          .required("obligations", Types.set(Obligation.SCHEMA, 0, 8, "Obligations."))
          .required("policy", PolicyRef.SCHEMA)
          .required("risk_revision", Types.nonNegative("Risk revision."))
          .required("evaluated_at", Types.timestamp("Evaluation time."))
          .build();

  public Decision {
    Checks.present(id, "decision_id");
    Checks.present(actionId, "action_id");
    Checks.present(actionDigest, "action_digest");
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task");
    Checks.range(lifecycleGeneration, 1, Types.MAX_SAFE, "lifecycle_generation");
    Checks.present(outcome, "outcome");
    reasonCodes =
        Sets.sortedUnique(Checks.present(reasonCodes, "reason_codes"), c -> c, "reason_codes");
    reasonCodes.forEach(
        c -> Checks.rule(Types.REASON_CODE.matcher(c).matches(), "reason_codes", "format"));
    Checks.rule(!reasonCodes.isEmpty(), "reason_codes", "at least one reason code");
    obligations =
        Sets.sortedUnique(
            Checks.present(obligations, "obligations"), o -> o.type().wire(), "obligations");
    Checks.present(policy, "policy");
    Checks.range(riskRevision, 0, Types.MAX_SAFE, "risk_revision");
    Timestamps.requireMillis(Checks.present(evaluatedAt, "evaluated_at"), "evaluated_at");
    boolean approvalRequired =
        obligations.stream().anyMatch(o -> o.type() == ObligationType.EXACT_ACTION_APPROVAL);
    switch (outcome) {
      case DENY -> Checks.rule(obligations.isEmpty(), "obligations", "a denial has no obligations");
      case REQUIRE_APPROVAL ->
          Checks.rule(approvalRequired, "obligations", "requires an exact-action approval");
      case ALLOW ->
          Checks.rule(!approvalRequired, "obligations", "ALLOW cannot carry approval obligations");
    }
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("decision_id", id.value())
        .put("action_id", actionId.value())
        .put("action_digest", actionDigest.value())
        .put("tenant_id", tenant.value())
        .put("task", task.toJson())
        .put("lifecycle_generation", lifecycleGeneration)
        .put("outcome", outcome.wire())
        .putArray("reason_codes", reasonCodes, JsonString::new)
        .put("obligations", Wire.objects(obligations, Obligation::toJson))
        .put("policy", policy.toJson())
        .put("risk_revision", riskRevision)
        .put("evaluated_at", Timestamps.format(evaluatedAt))
        .build();
  }

  public static Decision fromFields(Fields f) {
    return new Decision(
        new DecisionId(f.string("decision_id")),
        new ActionId(f.string("action_id")),
        new Digest(f.string("action_digest")),
        new TenantId(f.string("tenant_id")),
        f.object("task", TaskBindingRef::fromFields),
        f.integer("lifecycle_generation"),
        f.enumValue("outcome", DecisionOutcome.class),
        f.strings("reason_codes"),
        f.objects("obligations", Obligation::fromFields),
        f.object("policy", PolicyRef::fromFields),
        f.integer("risk_revision"),
        f.timestamp("evaluated_at"));
  }
}
