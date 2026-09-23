package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.CompletionConditionType;
import dev.fuzegate.contracts.model.CreationChannel;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TemplateId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Smaller Task Contract parts: approval obligations, validity, completion conditions, provenance.
 */
public final class TaskTerms {

  private TaskTerms() {}

  /**
   * An approval obligation the task adds for an operation. Task obligations can only add to company
   * obligations; the strongest obligation always applies (TINV-02).
   *
   * @param operation operation it applies to (must be allowed by the contract)
   * @param obligation obligation type
   * @param tier approval tier
   * @param threshold applies only at or above this amount, if present
   */
  public record ApprovalObligation(
      Operation operation,
      ObligationType obligation,
      ApprovalTier tier,
      Optional<Money> threshold) {

    public static final ObjectSpec SCHEMA =
        ObjectSpec.builder("TaskApprovalObligation", "Task-added approval obligation.")
            .required("operation", Types.enumOf(Operation.class, "Operation."))
            .required("obligation", Types.enumOf(ObligationType.class, "Obligation."))
            .required("approval_tier", Types.enumOf(ApprovalTier.class, "Approval tier."))
            .optional("threshold", Money.SCHEMA)
            .build();

    public ApprovalObligation {
      Checks.present(operation, "operation");
      Checks.present(obligation, "obligation");
      Checks.present(tier, "approval_tier");
      Checks.present(threshold, "threshold");
    }

    public String sortKey() {
      return operation.wire() + "/" + obligation.wire();
    }

    public JsonObject toJson() {
      return JsonObject.builder()
          .put("operation", operation.wire())
          .put("obligation", obligation.wire())
          .put("approval_tier", tier.wire())
          .putIfPresent("threshold", threshold, Money::toJson)
          .build();
    }

    public static ApprovalObligation fromFields(Fields f) {
      return new ApprovalObligation(
          f.enumValue("operation", Operation.class),
          f.enumValue("obligation", ObligationType.class),
          f.enumValue("approval_tier", ApprovalTier.class),
          f.optObject("threshold", Money::fromFields));
    }
  }

  /**
   * Validity window; at most 90 days.
   *
   * @param notBefore start
   * @param expiresAt end (exclusive); must be after start
   */
  public record ValidityWindow(Instant notBefore, Instant expiresAt) {

    public static final Duration MAX_SPAN = Duration.ofDays(90);

    public static final ObjectSpec SCHEMA =
        ObjectSpec.builder("ValidityWindow", "Validity window (at most 90 days).")
            .required("not_before", Types.timestamp("Start."))
            .required("expires_at", Types.timestamp("End (exclusive)."))
            .build();

    public ValidityWindow {
      Timestamps.requireMillis(Checks.present(notBefore, "not_before"), "not_before");
      Timestamps.requireMillis(Checks.present(expiresAt, "expires_at"), "expires_at");
      Checks.rule(expiresAt.isAfter(notBefore), "expires_at", "must end after it starts");
      Checks.rule(!expiresAt.isAfter(notBefore.plus(MAX_SPAN)), "expires_at", "at most 90 days");
    }

    public boolean contains(Instant instant) {
      return !instant.isBefore(notBefore) && instant.isBefore(expiresAt);
    }

    public JsonObject toJson() {
      return JsonObject.builder()
          .put("not_before", Timestamps.format(notBefore))
          .put("expires_at", Timestamps.format(expiresAt))
          .build();
    }

    public static ValidityWindow fromFields(Fields f) {
      return new ValidityWindow(f.timestamp("not_before"), f.timestamp("expires_at"));
    }
  }

  /**
   * Structured completion condition, evaluated from trusted business evidence or an authorized
   * human; never from an agent's statement that it is finished.
   *
   * @param type condition type
   * @param resource resource it refers to; required except for HUMAN_CONFIRMATION
   */
  public record CompletionCondition(CompletionConditionType type, Optional<ResourceRef> resource) {

    public static final ObjectSpec SCHEMA =
        ObjectSpec.builder("CompletionCondition", "Structured completion condition.")
            .required("type", Types.enumOf(CompletionConditionType.class, "Condition type."))
            .optional("resource", ResourceRef.SCHEMA)
            .build();

    public CompletionCondition {
      Checks.present(type, "type");
      Checks.present(resource, "resource");
      Checks.rule(
          (type == CompletionConditionType.HUMAN_CONFIRMATION) != resource.isPresent(),
          "resource",
          "resource required exactly for evidence-based conditions");
    }

    public String sortKey() {
      return type.wire() + "/" + resource.map(ResourceRef::sortKey).orElse("");
    }

    public JsonObject toJson() {
      return JsonObject.builder()
          .put("type", type.wire())
          .putIfPresent("resource", resource, ResourceRef::toJson)
          .build();
    }

    public static CompletionCondition fromFields(Fields f) {
      return new CompletionCondition(
          f.enumValue("type", CompletionConditionType.class),
          f.optObject("resource", ResourceRef::fromFields));
    }
  }

  /**
   * Immutable template/version provenance of a contract version.
   *
   * @param template reviewed template id
   * @param templateVersion template version
   * @param templateDigest digest of the template version
   * @param createdBy actor that authored this version
   * @param channel authoring channel; must agree with the actor type
   * @param createdAt authoring time
   */
  public record Provenance(
      TemplateId template,
      long templateVersion,
      Digest templateDigest,
      TaskActor createdBy,
      CreationChannel channel,
      Instant createdAt) {

    public static final ObjectSpec SCHEMA =
        ObjectSpec.builder("TaskProvenance", "Immutable template/version provenance.")
            .required("template_id", Types.identifier("Reviewed template."))
            .required("template_version", Types.integer(1, Integer.MAX_VALUE, "Template version."))
            .required("template_digest", Types.digest("Template version digest."))
            .required("created_by", TaskActor.SCHEMA)
            .required("creation_channel", Types.enumOf(CreationChannel.class, "Authoring channel."))
            .required("created_at", Types.timestamp("Authoring time."))
            .build();

    public Provenance {
      Checks.present(template, "template_id");
      Checks.range(templateVersion, 1, Integer.MAX_VALUE, "template_version");
      Checks.present(templateDigest, "template_digest");
      Checks.present(createdBy, "created_by");
      Checks.present(channel, "creation_channel");
      Timestamps.requireMillis(Checks.present(createdAt, "created_at"), "created_at");
      TaskActorType expected =
          switch (channel) {
            case TRUSTED_WORKFLOW -> TaskActorType.TRUSTED_WORKFLOW;
            case AUTHORIZED_HUMAN -> TaskActorType.AUTHORIZED_HUMAN;
            case MODEL_DRAFT -> TaskActorType.MODEL;
          };
      Checks.rule(
          createdBy.type() == expected, "creation_channel", "channel must match the actor type");
    }

    public JsonObject toJson() {
      return JsonObject.builder()
          .put("template_id", template.value())
          .put("template_version", templateVersion)
          .put("template_digest", templateDigest.value())
          .put("created_by", createdBy.toJson())
          .put("creation_channel", channel.wire())
          .put("created_at", Timestamps.format(createdAt))
          .build();
    }

    public static Provenance fromFields(Fields f) {
      return new Provenance(
          new TemplateId(f.string("template_id")),
          f.integer("template_version"),
          new Digest(f.string("template_digest")),
          f.object("created_by", TaskActor::fromFields),
          f.enumValue("creation_channel", CreationChannel.class),
          f.timestamp("created_at"));
    }
  }
}
