package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * Exact-action approval binding (source plan section 7, INV-06): the action digest plus identity,
 * task version, mutable security state, maximum effect, executor and tier. Its digest is what an
 * approval grant binds; any single-field change yields a different digest, so a materially
 * different action or state can never reuse an approval.
 *
 * @param actionId action id
 * @param actionDigest {@link ResolvedAction#actionDigest()}
 * @param identity trusted identity (tenant, principal, workload, run, lineage)
 * @param task Task Contract version
 * @param state mutable security state
 * @param maxEffect maximum effect authorized
 * @param executor executor that may consume the grant
 * @param tier approval tier
 */
public record ApprovalEnvelope(
    ActionId actionId,
    Digest actionDigest,
    ActionIdentity identity,
    TaskBindingRef task,
    MutableStateBinding state,
    EffectCeiling maxEffect,
    ExecutorId executor,
    ApprovalTier tier) {

  public static final String SCHEMA_VERSION = "fuzegate.approval-envelope.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ApprovalEnvelope", "Exact-action approval binding.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("action_id", Types.identifier("Action id."))
          .required("action_digest", Types.digest("Action digest."))
          .required("identity", ActionIdentity.SCHEMA)
          .required("task", TaskBindingRef.SCHEMA)
          .required("state", MutableStateBinding.SCHEMA)
          .required("max_effect", EffectCeiling.SCHEMA)
          .required("executor_id", Types.identifier("Executor allowed to consume the grant."))
          .required("approval_tier", Types.enumOf(ApprovalTier.class, "Approval tier."))
          .build();

  public ApprovalEnvelope {
    Checks.present(actionId, "action_id");
    Checks.present(actionDigest, "action_digest");
    Checks.present(identity, "identity");
    Checks.present(task, "task");
    Checks.present(state, "state");
    Checks.present(maxEffect, "max_effect");
    Checks.present(executor, "executor_id");
    Checks.present(tier, "approval_tier");
    Checks.rule(tier != ApprovalTier.AUTOMATIC, "approval_tier", "automatic tier needs no grant");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("action_id", actionId.value())
        .put("action_digest", actionDigest.value())
        .put("identity", identity.toJson())
        .put("task", task.toJson())
        .put("state", state.toJson())
        .put("max_effect", maxEffect.toJson())
        .put("executor_id", executor.value())
        .put("approval_tier", tier.wire())
        .build();
  }

  public Digest digest() {
    return Digests.of(
        state.replyBinding().isPresent()
            ? DigestDomain.REPLY_APPROVAL_ENVELOPE
            : DigestDomain.APPROVAL_ENVELOPE,
        toJson());
  }

  public static ApprovalEnvelope fromFields(Fields f) {
    return new ApprovalEnvelope(
        new ActionId(f.string("action_id")),
        new Digest(f.string("action_digest")),
        f.object("identity", ActionIdentity::fromFields),
        f.object("task", TaskBindingRef::fromFields),
        f.object("state", MutableStateBinding::fromFields),
        f.object("max_effect", EffectCeiling::fromFields),
        new ExecutorId(f.string("executor_id")),
        f.enumValue("approval_tier", ApprovalTier.class));
  }
}
