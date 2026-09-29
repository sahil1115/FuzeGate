package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResourceVersion;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.domain.resolution.TargetSnapshot;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Builds the trusted preview of one {@code refund.create} (AT-APPR-01). Every field comes from a
 * trusted input, and the inputs must agree with each other: an envelope, action, resolution and
 * decision that disagree on anything the approver relies on give no preview at all, and the caller
 * holds the action ("hold if preview unavailable", architecture step 7).
 */
public final class RefundPreviews {

  /** Why no preview could be built; the action is held, never approved blind. */
  public static final class PreviewUnavailableException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    PreviewUnavailableException(String reason) {
      super(reason);
    }
  }

  private RefundPreviews() {}

  /**
   * The preview of a refund awaiting approval.
   *
   * @param envelope the exact-action approval envelope the grant will bind
   * @param action the trusted resolved action
   * @param refund its trusted resolution against the protected system
   * @param decision the REQUIRE_APPROVAL decision
   * @param requirement the approval requirement derived from the decision
   */
  public static ApprovalPreview of(
      ApprovalEnvelope envelope,
      ResolvedAction action,
      ResolvedRefund refund,
      DecisionFacts decision,
      ApprovalRequirement requirement) {
    if (!(action.arguments() instanceof RefundCreateArguments args)) {
      throw unavailable("NOT_A_REFUND");
    }
    TargetSnapshot snapshot = refund.snapshot();
    require(decision.outcome() == DecisionOutcome.REQUIRE_APPROVAL, "DECISION_NOT_APPROVABLE");
    require(refund.matches(action), "RESOLUTION_MISMATCH");
    require(envelope.actionId().equals(action.actionId()), "ENVELOPE_ACTION");
    require(envelope.actionDigest().equals(action.actionDigest()), "ENVELOPE_ACTION_DIGEST");
    require(envelope.identity().equals(action.identity()), "ENVELOPE_IDENTITY");
    require(envelope.task().equals(action.task()), "ENVELOPE_TASK");
    require(envelope.tier() == requirement.tier(), "ENVELOPE_TIER");
    require(envelope.state().policy().equals(decision.policy()), "ENVELOPE_POLICY");
    require(envelope.state().riskRevision() == decision.riskRevision(), "ENVELOPE_RISK");
    require(
        Set.copyOf(envelope.state().resourceVersions()).containsAll(refund.resourceVersions()),
        "ENVELOPE_RESOURCE_VERSION");
    EffectCeiling expected =
        new EffectCeiling(
            action.effect().maxAmount(),
            action.effect().maxRecords(),
            action.effect().maxRecipients());
    require(envelope.maxEffect().equals(expected), "ENVELOPE_MAX_EFFECT");
    require(action.effect().maxAmount().equals(Optional.of(args.amount())), "EFFECT_AMOUNT");
    Money before = refund.refundableRemaining();
    require(before.currency().equals(args.amount().currency()), "CURRENCY");
    require(args.amount().notGreaterThan(before), "AMOUNT_ABOVE_REMAINING");
    Money after = new Money(before.minorUnits() - args.amount().minorUnits(), before.currency());

    Map<ConfirmationField, String> confirmation = new EnumMap<>(ConfirmationField.class);
    for (ConfirmationField field : requirement.typedConfirmation()) {
      confirmation.put(
          field,
          switch (field) {
            case TARGET -> snapshot.order().value();
            case AMOUNT -> Amounts.display(args.amount());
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
            .put("operation", Operation.REFUND_CREATE.wire())
            .put("adapter", action.adapter().value())
            .put(
                "task",
                JsonObject.builder()
                    .put("task_id", action.task().taskId().value())
                    .put("contract_version", action.task().contractVersion())
                    .put("contract_digest", action.task().contractDigest().value())
                    .put("lifecycle_generation", envelope.state().taskLifecycleGeneration())
                    .put("environment", snapshot.destination().environment().wire())
                    .build())
            .put(
                "target",
                JsonObject.builder()
                    .put("kind", "ORDER")
                    .put("order_id", snapshot.order().value())
                    .put("customer_id", snapshot.customer().value())
                    .put("payment_id", snapshot.payment().value())
                    .put("admitted_by", snapshot.basis().name())
                    .build())
            .put(
                "recipient",
                JsonObject.builder()
                    .put("kind", "ORIGINAL_PAYMENT_INSTRUMENT")
                    .put("reference", snapshot.recipient().value())
                    .build())
            .put("amount", Amounts.json(args.amount()))
            .put("refund_reason", args.reason().wire())
            .put(
                "state_before",
                JsonObject.builder().put("refundable_remaining", Amounts.json(before)).build())
            .put(
                "state_after",
                JsonObject.builder().put("refundable_remaining", Amounts.json(after)).build())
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
                    .put("destination_id", snapshot.destination().id().value())
                    .put("destination_class", snapshot.destination().destinationClass().wire())
                    .put("environment", snapshot.destination().environment().wire())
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

  static PreviewUnavailableException unavailable(String reason) {
    return new PreviewUnavailableException(reason);
  }
}
