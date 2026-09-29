package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.domain.release.ResolvedReply;
import java.util.List;
import java.util.Optional;

/**
 * The broker's request to open an exact-action approval of a {@code customer.reply} (Phase 12,
 * internal wire form): the envelope it bound, the trusted resolved action, the executor's reply
 * resolution (descriptors only), the policy decision and the agent's rationale (shown only as
 * unverified text). The control service builds the requirement and the trusted preview itself.
 *
 * @param envelope exact-action approval envelope
 * @param action trusted resolved action
 * @param reply trusted reply resolution
 * @param decision the policy decision (REQUIRE_APPROVAL)
 * @param rationale agent rationale, if any
 */
public record ReplyApprovalOpenings(
    ApprovalEnvelope envelope,
    ResolvedAction action,
    ResolvedReply reply,
    DecisionFacts decision,
    Optional<String> rationale) {

  public static final String SCHEMA_VERSION = "fuzegate.reply-approval-opening.v1";

  public static final ParseLimits LIMITS = ApprovalOpenings.LIMITS;

  private static final ObjectSpec DECISION =
      ObjectSpec.builder("ReplyApprovalOpeningDecision", "The policy decision to approve.")
          .required("outcome", Types.enumOf(DecisionOutcome.class, "Outcome."))
          .required("reason_code", Types.reasonCode("Stable reason."))
          .required("obligations", Types.list(Obligation.SCHEMA, 0, 16, "Obligations."))
          .required("policy", PolicyRef.SCHEMA)
          .required(
              "determining_policies",
              Types.list(Types.identifier("Policy id."), 0, 16, "Determining policies."))
          .required("risk_level", Types.reasonCode("NONE, ELEVATED or HIGH."))
          .required("risk_revision", Types.nonNegative("Trusted risk revision."))
          .build();

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ReplyApprovalOpening", "Open a reply approval (internal).")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Wire version."))
          .required("envelope", ApprovalEnvelope.SCHEMA)
          .required("action", ResolvedAction.SCHEMA)
          .required("reply_resolution", ResolvedReply.SCHEMA)
          .required("decision", DECISION)
          .optional(
              "rationale",
              Types.text(ActionProposal.MAX_RATIONALE_CODE_POINTS, "Unverified agent rationale."))
          .build();

  public byte[] bytes() {
    return CanonicalJson.bytes(
        JsonObject.builder()
            .put("schema_version", SCHEMA_VERSION)
            .put("envelope", envelope.toJson())
            .put("action", action.toJson())
            .put("reply_resolution", reply.toJson())
            .put(
                "decision",
                JsonObject.builder()
                    .put("outcome", decision.outcome().wire())
                    .put("reason_code", decision.reasonCode())
                    .put("obligations", Wire.objects(decision.obligations(), Obligation::toJson))
                    .put("policy", decision.policy().toJson())
                    .putArray(
                        "determining_policies", decision.determiningPolicies(), JsonString::new)
                    .put("risk_level", decision.riskLevel())
                    .put("risk_revision", decision.riskRevision())
                    .build())
            .putIfPresent("rationale", rationale, JsonString::new)
            .build());
  }

  public static ReplyApprovalOpenings parse(byte[] document) {
    return Contracts.parse(document, LIMITS, SCHEMA, ReplyApprovalOpenings::fromFields);
  }

  private static ReplyApprovalOpenings fromFields(Fields f) {
    return new ReplyApprovalOpenings(
        f.object("envelope", ApprovalEnvelope::fromFields),
        f.object("action", ResolvedAction::fromFields),
        f.object("reply_resolution", ResolvedReply::fromFields),
        f.object("decision", ReplyApprovalOpenings::decision),
        f.optString("rationale"));
  }

  private static DecisionFacts decision(Fields f) {
    List<Obligation> obligations = f.objects("obligations", Obligation::fromFields);
    return new DecisionFacts(
        f.enumValue("outcome", DecisionOutcome.class),
        f.string("reason_code"),
        obligations,
        f.object("policy", PolicyRef::fromFields),
        f.strings("determining_policies"),
        f.string("risk_level"),
        f.integer("risk_revision"));
  }
}
