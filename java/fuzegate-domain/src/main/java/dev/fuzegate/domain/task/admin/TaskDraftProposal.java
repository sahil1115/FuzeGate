package dev.fuzegate.domain.task.admin;

import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.TemplateId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.TextRules;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskTerms.CompletionCondition;
import dev.fuzegate.contracts.task.WorkloadBinding;
import java.util.List;
import java.util.Optional;

/**
 * A proposed task, possibly incomplete (TINV-04, TINV-10). It is what a model, an agent or a human
 * drafts; it carries no authority and may lack exactly the facts that matter. Tenant, initiating
 * principal and author come from the authenticated caller, never from the document. {@link
 * DraftAssessment} lists what must be clarified before it can become a contract; nothing missing is
 * ever filled with a default that widens scope (no default environment, target or ceiling).
 *
 * @param template reviewed template the draft instantiates
 * @param templateVersion template version
 * @param objective descriptive objective
 * @param operations proposed operations (possibly empty)
 * @param environment proposed environment, if stated
 * @param resources proposed exact resources or bounded selectors (possibly empty)
 * @param unresolvedTargets free-text target mentions that were not resolved to ids
 * @param destinations proposed destination rules, if stated
 * @param ceilings proposed ceilings, if stated
 * @param validitySeconds proposed validity length, if stated
 * @param workloads proposed workloads (possibly empty)
 * @param completionConditions proposed completion conditions (empty means human confirmation)
 */
public record TaskDraftProposal(
    TemplateId template,
    long templateVersion,
    String objective,
    List<Operation> operations,
    Optional<Environment> environment,
    List<ResourceScope> resources,
    List<String> unresolvedTargets,
    Optional<DestinationRules> destinations,
    Optional<TaskCeilings> ceilings,
    Optional<Long> validitySeconds,
    List<WorkloadBinding> workloads,
    List<CompletionCondition> completionConditions) {

  public static final String SCHEMA_VERSION = "fuzegate.task-draft.v1";
  private static final long MAX_VALIDITY = 90L * 24 * 3600;

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("TaskDraftProposal", "A proposed, possibly incomplete task.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("template_id", Types.identifier("Reviewed template."))
          .required("template_version", Types.integer(1, Integer.MAX_VALUE, "Template version."))
          .required(
              "objective",
              Types.text(TaskContract.MAX_OBJECTIVE_CODE_POINTS, "Descriptive objective."))
          .required(
              "operations",
              Types.set(Types.enumOf(Operation.class, "Operation."), 0, 4, "Operations."))
          .optional("environment", Types.enumOf(Environment.class, "Environment."))
          .required("resources", Types.set(ResourceScope.SCHEMA, 0, 32, "Resources."))
          .required(
              "unresolved_targets",
              Types.list(Types.text(200, "Unresolved mention."), 0, 8, "Unresolved targets."))
          .optional("destinations", DestinationRules.SCHEMA)
          .optional("ceilings", TaskCeilings.SCHEMA)
          .optional("validity_seconds", Types.integer(1, MAX_VALIDITY, "Validity length."))
          .required("workloads", Types.set(WorkloadBinding.SCHEMA, 0, 8, "Workloads."))
          .required(
              "completion_conditions",
              Types.set(CompletionCondition.SCHEMA, 0, 16, "Completion conditions."))
          .build();

  public TaskDraftProposal {
    Checks.present(template, "template_id");
    Checks.range(templateVersion, 1, Integer.MAX_VALUE, "template_version");
    Checks.present(objective, "objective");
    TextRules.check(objective, "/objective");
    operations = Sets.ofEnums(Checks.present(operations, "operations"), "operations");
    Checks.present(environment, "environment");
    resources =
        Sets.sortedUnique(
            Checks.present(resources, "resources"), ResourceScope::sortKey, "resources");
    unresolvedTargets = List.copyOf(Checks.present(unresolvedTargets, "unresolved_targets"));
    unresolvedTargets.forEach(t -> TextRules.check(t, "/unresolved_targets"));
    Checks.present(destinations, "destinations");
    Checks.present(ceilings, "ceilings");
    Checks.present(validitySeconds, "validity_seconds");
    validitySeconds.ifPresent(v -> Checks.range(v, 1, MAX_VALIDITY, "validity_seconds"));
    workloads =
        Sets.sortedUnique(
            Checks.present(workloads, "workloads"), WorkloadBinding::sortKey, "workloads");
    completionConditions =
        Sets.sortedUnique(
            Checks.present(completionConditions, "completion_conditions"),
            CompletionCondition::sortKey,
            "completion_conditions");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("template_id", template.value())
        .put("template_version", templateVersion)
        .put("objective", objective)
        .put("operations", Wire.enums(operations))
        .putIfPresent("environment", environment, e -> new JsonString(e.wire()))
        .put("resources", Wire.objects(resources, ResourceScope::toJson))
        .putArray("unresolved_targets", unresolvedTargets, JsonString::new)
        .putIfPresent("destinations", destinations, DestinationRules::toJson)
        .putIfPresent("ceilings", ceilings, TaskCeilings::toJson)
        .putIfPresent("validity_seconds", validitySeconds, JsonInteger::new)
        .put("workloads", Wire.objects(workloads, WorkloadBinding::toJson))
        .put(
            "completion_conditions",
            Wire.objects(completionConditions, CompletionCondition::toJson))
        .build();
  }

  public static TaskDraftProposal fromFields(Fields f) {
    return new TaskDraftProposal(
        new TemplateId(f.string("template_id")),
        f.integer("template_version"),
        f.string("objective"),
        f.enums("operations", Operation.class),
        f.optEnum("environment", Environment.class),
        f.objects("resources", ResourceScope::fromFields),
        f.strings("unresolved_targets"),
        f.optObject("destinations", DestinationRules::fromFields),
        f.optObject("ceilings", TaskCeilings::fromFields),
        f.optInteger("validity_seconds"),
        f.objects("workloads", WorkloadBinding::fromFields),
        f.objects("completion_conditions", CompletionCondition::fromFields));
  }
}
