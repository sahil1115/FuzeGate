package dev.fuzegate.domain.task.admin;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import dev.fuzegate.contracts.task.TaskTerms.CompletionCondition;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.domain.approval.Amounts;
import dev.fuzegate.domain.approval.ConfirmationField;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The trusted scope and impact preview of a task activation, resumption or amendment (TINV-09,
 * TINV-10). It is rendered only from the stored contract versions: targets, environment, ceilings,
 * expiry and the before/after permissions, the widened and narrowed dimensions and the review that
 * applies. The objective is shown, labelled descriptive; it is never the authority.
 *
 * @param body canonical impact document
 * @param confirmationValues exact values a reviewer must type for each confirmation field
 */
public record TaskImpact(JsonObject body, Map<ConfirmationField, String> confirmationValues) {

  public static final String SCHEMA_VERSION = "fuzegate.task-impact.v1";
  public static final String OBJECTIVE_LABEL = "DESCRIPTIVE ONLY: the objective grants nothing";

  public TaskImpact {
    confirmationValues = Map.copyOf(new EnumMap<>(confirmationValues));
  }

  public Digest digest() {
    return Digests.of(DigestDomain.TASK_IMPACT, body);
  }

  /**
   * The impact of {@code next} replacing {@code current} (empty for a first activation).
   *
   * @param current the version in force, if any
   * @param next the version to activate or publish
   * @param generation the lifecycle generation the review is bound to
   * @param change the classification, for an amendment
   * @param requirement the review that applies
   */
  public static TaskImpact of(
      Optional<TaskContract> current,
      TaskContract next,
      long generation,
      Optional<ContractChange> change,
      TaskReviewRequirement requirement) {
    Map<ConfirmationField, String> confirmation = new EnumMap<>(ConfirmationField.class);
    for (ConfirmationField field : requirement.votes().typedConfirmation()) {
      confirmation.put(
          field,
          switch (field) {
            case TASK -> next.taskId().value();
            case ENVIRONMENT -> next.environment().wire();
            case TOTAL_SPEND -> Amounts.display(next.ceilings().maxTotalSpend().orElseThrow());
            default -> throw new IllegalArgumentException("not a task confirmation field");
          });
    }
    JsonObject.Builder confirmationJson = JsonObject.builder();
    confirmation.forEach((field, value) -> confirmationJson.put(field.name(), value));
    JsonObject body =
        JsonObject.builder()
            .put("schema_version", SCHEMA_VERSION)
            .put("kind", requirement.kind().name())
            .put("tenant_id", next.tenant().value())
            .put("task_id", next.taskId().value())
            .put("lifecycle_generation", generation)
            .put("initiating_principal", next.initiatingPrincipal().value())
            .put(
                "provenance",
                JsonObject.builder()
                    .put("template_id", next.provenance().template().value())
                    .put("template_version", next.provenance().templateVersion())
                    .put("template_digest", next.provenance().templateDigest().value())
                    .put("created_by", next.provenance().createdBy().toJson())
                    .put("creation_channel", next.provenance().channel().wire())
                    .build())
            .put(
                "objective",
                JsonObject.builder()
                    .put("label", OBJECTIVE_LABEL)
                    .put("text", next.objective())
                    .build())
            .putIfPresent("before", current, TaskImpact::permissions)
            .put("after", permissions(next))
            .put("change_class", change.map(c -> c.changeClass().name()).orElse("ACTIVATION"))
            .putArray(
                "widened", change.map(ContractChange::widened).orElse(List.of()), JsonString::new)
            .putArray(
                "narrowed", change.map(ContractChange::narrowed).orElse(List.of()), JsonString::new)
            .put("risk", requirement.risk().name())
            .put(
                "review",
                JsonObject.builder()
                    .put("reviews_required", requirement.votes().approvalsRequired())
                    .put("self_review_allowed", requirement.votes().selfApprovalAllowed())
                    .put("mfa_required", requirement.votes().mfaRequired())
                    .put("typed_confirmation", Wire.enums(requirement.votes().typedConfirmation()))
                    .put("delay_seconds", requirement.delay().toSeconds())
                    .build())
            .put("confirmation", confirmationJson.build())
            .build();
    return new TaskImpact(body, confirmation);
  }

  /** The permissions one contract version grants, as the reviewer sees them. */
  static JsonObject permissions(TaskContract contract) {
    return JsonObject.builder()
        .put("contract_version", contract.contractVersion())
        .put("contract_digest", contract.contractDigest().value())
        .put("environment", contract.environment().wire())
        .put("workloads", Wire.objects(contract.workloads(), WorkloadBinding::toJson))
        .put("allowed_operations", Wire.enums(contract.allowedOperations()))
        .put("prohibited_operations", Wire.enums(contract.prohibitedOperations()))
        .put("resources", Wire.objects(contract.resources(), ResourceScope::toJson))
        .put("destinations", contract.destinations().toJson())
        .put("ceilings", contract.ceilings().toJson())
        .put(
            "approval_obligations",
            Wire.objects(contract.approvalObligations(), ApprovalObligation::toJson))
        .put(
            "validity",
            JsonObject.builder()
                .put("not_before", Timestamps.format(contract.validity().notBefore()))
                .put("expires_at", Timestamps.format(contract.validity().expiresAt()))
                .build())
        .put(
            "completion_conditions",
            Wire.objects(contract.completionConditions(), CompletionCondition::toJson))
        .build();
  }
}
