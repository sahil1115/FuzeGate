package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.CustomerReplyArguments;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResourceVersion;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.domain.release.ReplyTemplates;
import dev.fuzegate.domain.release.ResolvedReply;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Builds the trusted preview of one {@code customer.reply} (Phase 12, AT-APPR-01). It shows the
 * approver exactly what the release binds: the ticket and its customer (the only recipient) with
 * the customer's registered channel kind, the template, every slot, the data classes, the maximum
 * size, the destination, the policy and risk, and the bound versions. Agent-written slot text is
 * part of the action and is shown verbatim but marked agent-authored; typed references are shown as
 * descriptors (field, data subject, covering declassification), never as values. Inputs that
 * disagree give no preview, and the action is held.
 */
public final class ReplyPreviews {

  private ReplyPreviews() {}

  /**
   * The preview of a reply awaiting approval.
   *
   * @param envelope the exact-action approval envelope the grant will bind
   * @param action the trusted resolved action
   * @param reply its trusted resolution
   * @param decision the REQUIRE_APPROVAL decision
   * @param requirement the approval requirement derived from the decision
   */
  public static ApprovalPreview of(
      ApprovalEnvelope envelope,
      ResolvedAction action,
      ResolvedReply reply,
      dev.fuzegate.domain.release.RunLabel label,
      DecisionFacts decision,
      ApprovalRequirement requirement) {
    if (!(action.arguments() instanceof CustomerReplyArguments args)) {
      throw unavailable("NOT_A_REPLY");
    }
    require(decision.outcome() == DecisionOutcome.REQUIRE_APPROVAL, "DECISION_NOT_APPROVABLE");
    require(reply.matches(action), "RESOLUTION_MISMATCH");
    require(envelope.state().replyBinding().isPresent(), "REPLY_BINDING_MISSING");
    require(
        envelope.state().replyBinding().orElseThrow().equals(reply.binding(label)),
        "REPLY_BINDING_MISMATCH");
    require(envelope.actionId().equals(action.actionId()), "ENVELOPE_ACTION");
    require(envelope.actionDigest().equals(action.actionDigest()), "ENVELOPE_ACTION_DIGEST");
    require(envelope.identity().equals(action.identity()), "ENVELOPE_IDENTITY");
    require(envelope.task().equals(action.task()), "ENVELOPE_TASK");
    require(envelope.tier() == requirement.tier(), "ENVELOPE_TIER");
    require(envelope.state().policy().equals(decision.policy()), "ENVELOPE_POLICY");
    require(envelope.state().riskRevision() == decision.riskRevision(), "ENVELOPE_RISK");
    require(
        Set.copyOf(envelope.state().resourceVersions())
            .equals(Set.copyOf(reply.resourceVersions())),
        "ENVELOPE_RESOURCE_VERSION");
    EffectCeiling expected =
        new EffectCeiling(
            action.effect().maxAmount(),
            action.effect().maxRecords(),
            action.effect().maxRecipients());
    require(envelope.maxEffect().equals(expected), "ENVELOPE_MAX_EFFECT");
    require(action.effect().maxRecipients() == 1, "ONE_RECIPIENT");

    ReplyTemplates.Spec spec = ReplyTemplates.spec(args.template());
    List<JsonValue> slots = new ArrayList<>();
    for (Map.Entry<String, String> e : args.fields().entrySet()) {
      ReplyTemplates.Slot slot = spec.slots().get(e.getKey());
      require(slot != null, "SLOT_UNKNOWN");
      JsonObject.Builder b =
          JsonObject.builder().put("slot", e.getKey()).put("type", slot.type().name());
      switch (slot.type()) {
        case FREE_TEXT -> b.put("agent_authored", true).put("text", e.getValue());
        case ORDER_ID -> b.put("agent_authored", false).put("order_id", e.getValue());
        case REFERENCE -> {
          ResolvedReply.Reference ref =
              reply.references().stream()
                  .filter(r -> r.slot().equals(e.getKey()))
                  .findFirst()
                  .orElseThrow(() -> unavailable("REFERENCE_UNRESOLVED"));
          b.put("agent_authored", false)
              .put("reference_id", ref.reference())
              .put("field", ref.field().wire())
              .put("data_class", ref.field().dataClass().wire())
              .put("subject", ref.subject().value())
              .put("source", ref.source().toJson())
              .put("value_binding", ref.valueBinding().value())
              .putIfPresent("declassification_id", ref.declassification(), JsonString::new);
        }
      }
      slots.add(b.build());
    }

    Map<ConfirmationField, String> confirmation = new EnumMap<>(ConfirmationField.class);
    for (ConfirmationField field : requirement.typedConfirmation()) {
      confirmation.put(
          field,
          switch (field) {
            case TARGET -> reply.ticket().value();
            default -> throw unavailable("CONFIRMATION_FIELD");
          });
    }
    JsonObject.Builder confirmationJson = JsonObject.builder();
    confirmation.forEach((field, value) -> confirmationJson.put(field.name(), value));

    JsonObject body =
        JsonObject.builder()
            .put("schema_version", ApprovalPreview.SCHEMA_VERSION)
            .put("tenant_id", action.identity().tenant().value())
            .put("initiating_principal", action.identity().initiatingPrincipal().value())
            .put("workload_id", action.identity().workload().value())
            .put("run_id", action.identity().run().value())
            .put("action_id", action.actionId().value())
            .put("action_digest", action.actionDigest().value())
            .put("operation", Operation.CUSTOMER_REPLY.wire())
            .put("adapter", action.adapter().value())
            .put(
                "task",
                JsonObject.builder()
                    .put("task_id", action.task().taskId().value())
                    .put("contract_version", action.task().contractVersion())
                    .put("contract_digest", action.task().contractDigest().value())
                    .put("lifecycle_generation", envelope.state().taskLifecycleGeneration())
                    .put("environment", reply.destination().environment().wire())
                    .build())
            .put(
                "target",
                JsonObject.builder()
                    .put("kind", "TICKET")
                    .put("ticket_id", reply.ticket().value())
                    .put("customer_id", reply.recipient().value())
                    .build())
            .put(
                "recipient",
                JsonObject.builder()
                    .put("kind", "TICKET_CUSTOMER_REGISTERED_CHANNEL")
                    .put("customer_id", reply.recipient().value())
                    .put("channel", reply.channel())
                    .put("count", 1)
                    .build())
            .put("template_id", args.template().wire())
            .put("reply_binding", envelope.state().replyBinding().orElseThrow().value())
            .putArray("label_classes", label.classNames(), JsonString::new)
            .putArray("label_subjects", label.subjectIds(), JsonString::new)
            .put("slots", new JsonArray(slots))
            .put(
                "orders",
                new JsonArray(
                    reply.orders().stream()
                        .<JsonValue>map(o -> new JsonString(o.value()))
                        .toList()))
            .put("max_bytes", reply.maxBytes())
            .put(
                "resource_versions",
                Wire.objects(envelope.state().resourceVersions(), ResourceVersion::toJson))
            .put("max_effect", envelope.maxEffect().toJson())
            .put("reversibility", action.effect().reversibility().wire())
            .put("durable_side_effects", action.effect().durableSideEffects())
            .put("capabilities", Wire.enums(action.capabilities()))
            .put("data_classes", Wire.enums(action.dataClasses()))
            .put(
                "destination",
                JsonObject.builder()
                    .put("destination_id", reply.destination().id().value())
                    .put("destination_class", reply.destination().destinationClass().wire())
                    .put("environment", reply.destination().environment().wire())
                    .build())
            .put(
                "policy",
                JsonObject.builder()
                    .put("bundle_digest", decision.policy().bundleDigest().value())
                    .put("revision", decision.policy().revision())
                    .put("outcome", decision.outcome().wire())
                    .put("reason", decision.reasonCode())
                    .put("obligations", Wire.objects(decision.obligations(), o -> o.toJson()))
                    .putArray(
                        "determining_policies", decision.determiningPolicies(), JsonString::new)
                    .build())
            .put(
                "risk",
                JsonObject.builder()
                    .put("level", decision.riskLevel())
                    .put("revision", decision.riskRevision())
                    .build())
            .put("kill_generation", envelope.state().killGeneration())
            .put("executor_id", envelope.executor().value())
            .put(
                "approval",
                JsonObject.builder()
                    .put("tier", requirement.tier().wire())
                    .put("approvals_required", requirement.approvalsRequired())
                    .put("initiator_must_approve", requirement.initiatorMustApprove())
                    .put("self_approval_allowed", requirement.selfApprovalAllowed())
                    .put("mfa_required", requirement.mfaRequired())
                    .put("typed_confirmation", Wire.enums(requirement.typedConfirmation()))
                    .build())
            .put("confirmation", confirmationJson.build())
            .build();
    return new ApprovalPreview(body, confirmation);
  }

  private static void require(boolean condition, String reason) {
    if (!condition) {
      throw unavailable(reason);
    }
  }

  private static RefundPreviews.PreviewUnavailableException unavailable(String reason) {
    return RefundPreviews.unavailable(reason);
  }
}
