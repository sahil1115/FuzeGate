package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.TextRules;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import dev.fuzegate.contracts.task.TaskTerms.CompletionCondition;
import dev.fuzegate.contracts.task.TaskTerms.Provenance;
import dev.fuzegate.contracts.task.TaskTerms.ValidityWindow;
import java.util.List;

/**
 * Immutable contents of one Task Contract version (ADR-0006). The objective is descriptive only;
 * the deterministic constraints (operations, resources, environment, destinations, ceilings,
 * validity) are the authorization boundary. Lifecycle state and generation are NOT part of the
 * contract: they are tracked separately and change without a new version.
 *
 * @param taskId task
 * @param contractVersion immutable version number (1, 2, ...)
 * @param tenant tenant
 * @param initiatingPrincipal principal on whose behalf the task runs
 * @param workloads workloads/runs the contract authorizes (a set, 1..8)
 * @param lineage parent and root task
 * @param environment the only environment the task may act in
 * @param objective descriptive objective (never parsed for authority)
 * @param allowedOperations registered operations permitted (a set, 1..4)
 * @param prohibitedOperations operations explicitly prohibited (a set, disjoint from allowed)
 * @param resources exact resources or bounded selectors (a set, 1..32)
 * @param destinations destination and data-class rules
 * @param ceilings cumulative ceilings
 * @param approvalObligations task-added approval obligations (a set, 0..16)
 * @param validity validity window
 * @param completionConditions structured completion conditions (a set, 1..16)
 * @param provenance immutable template/version provenance
 */
public record TaskContract(
    TaskId taskId,
    long contractVersion,
    TenantId tenant,
    PrincipalId initiatingPrincipal,
    List<WorkloadBinding> workloads,
    TaskLineage lineage,
    Environment environment,
    String objective,
    List<Operation> allowedOperations,
    List<Operation> prohibitedOperations,
    List<ResourceScope> resources,
    DestinationRules destinations,
    TaskCeilings ceilings,
    List<ApprovalObligation> approvalObligations,
    ValidityWindow validity,
    List<CompletionCondition> completionConditions,
    Provenance provenance) {

  public static final String SCHEMA_VERSION = "fuzegate.task-contract.v1";
  public static final int MAX_OBJECTIVE_CODE_POINTS = 2_000;

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "TaskContract",
              "Immutable Task Contract version. Deterministic constraints are the boundary; the"
                  + " objective is descriptive only.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("task_id", Types.identifier("Task id."))
          .required("contract_version", Types.integer(1, Integer.MAX_VALUE, "Immutable version."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("initiating_principal", Types.identifier("Initiating principal."))
          .required("workloads", Types.set(WorkloadBinding.SCHEMA, 1, 8, "Authorized workloads."))
          .required("lineage", TaskLineage.SCHEMA)
          .required("environment", Types.enumOf(Environment.class, "Only permitted environment."))
          .required(
              "objective",
              Types.text(MAX_OBJECTIVE_CODE_POINTS, "Descriptive objective; never authority."))
          .required(
              "allowed_operations",
              Types.set(Types.enumOf(Operation.class, "Operation."), 1, 4, "Allowed operations."))
          .required(
              "prohibited_operations",
              Types.set(Types.enumOf(Operation.class, "Operation."), 0, 4, "Prohibited."))
          .required("resources", Types.set(ResourceScope.SCHEMA, 1, 32, "Resource scope."))
          .required("destinations", DestinationRules.SCHEMA)
          .required("ceilings", TaskCeilings.SCHEMA)
          .required(
              "approval_obligations",
              Types.set(ApprovalObligation.SCHEMA, 0, 16, "Task-added approval obligations."))
          .required("validity", ValidityWindow.SCHEMA)
          .required(
              "completion_conditions",
              Types.set(CompletionCondition.SCHEMA, 1, 16, "Structured completion conditions."))
          .required("provenance", Provenance.SCHEMA)
          .build();

  public TaskContract {
    Checks.present(taskId, "task_id");
    Checks.range(contractVersion, 1, Integer.MAX_VALUE, "contract_version");
    Checks.present(tenant, "tenant_id");
    Checks.present(initiatingPrincipal, "initiating_principal");
    workloads =
        Sets.sortedUnique(
            Checks.present(workloads, "workloads"), WorkloadBinding::sortKey, "workloads");
    Checks.rule(!workloads.isEmpty() && workloads.size() <= 8, "workloads", "1 to 8 workloads");
    Checks.present(lineage, "lineage");
    Checks.rule(
        lineage.parent().isPresent() != lineage.root().equals(taskId),
        "lineage",
        "a top-level task is its own root; a child or successor task has a different root");
    lineage
        .parent()
        .ifPresent(p -> Checks.rule(!p.equals(taskId), "lineage", "task cannot be its own parent"));
    Checks.present(environment, "environment");
    Checks.present(objective, "objective");
    TextRules.check(objective, "/objective");
    Checks.rule(
        objective.codePointCount(0, objective.length()) <= MAX_OBJECTIVE_CODE_POINTS,
        "objective",
        "objective too long");
    allowedOperations =
        Sets.ofEnums(Checks.present(allowedOperations, "allowed_operations"), "allowed_operations");
    Checks.rule(!allowedOperations.isEmpty(), "allowed_operations", "at least one operation");
    prohibitedOperations =
        Sets.ofEnums(
            Checks.present(prohibitedOperations, "prohibited_operations"), "prohibited_operations");
    for (Operation prohibited : prohibitedOperations) {
      Checks.rule(
          !allowedOperations.contains(prohibited),
          "prohibited_operations",
          "an operation cannot be both allowed and prohibited");
    }
    resources =
        Sets.sortedUnique(
            Checks.present(resources, "resources"), ResourceScope::sortKey, "resources");
    Checks.rule(
        !resources.isEmpty() && resources.size() <= 32, "resources", "1 to 32 scope entries");
    Checks.present(destinations, "destinations");
    Checks.present(ceilings, "ceilings");
    approvalObligations =
        Sets.sortedUnique(
            Checks.present(approvalObligations, "approval_obligations"),
            ApprovalObligation::sortKey,
            "approval_obligations");
    for (ApprovalObligation obligation : approvalObligations) {
      Checks.rule(
          allowedOperations.contains(obligation.operation()),
          "approval_obligations",
          "obligations may only refer to allowed operations");
    }
    Checks.present(validity, "validity");
    completionConditions =
        Sets.sortedUnique(
            Checks.present(completionConditions, "completion_conditions"),
            CompletionCondition::sortKey,
            "completion_conditions");
    Checks.rule(!completionConditions.isEmpty(), "completion_conditions", "at least one condition");
    Checks.present(provenance, "provenance");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("task_id", taskId.value())
        .put("contract_version", contractVersion)
        .put("tenant_id", tenant.value())
        .put("initiating_principal", initiatingPrincipal.value())
        .put("workloads", Wire.objects(workloads, WorkloadBinding::toJson))
        .put("lineage", lineage.toJson())
        .put("environment", environment.wire())
        .put("objective", objective)
        .put("allowed_operations", Wire.enums(allowedOperations))
        .put("prohibited_operations", Wire.enums(prohibitedOperations))
        .put("resources", Wire.objects(resources, ResourceScope::toJson))
        .put("destinations", destinations.toJson())
        .put("ceilings", ceilings.toJson())
        .put("approval_obligations", Wire.objects(approvalObligations, ApprovalObligation::toJson))
        .put("validity", validity.toJson())
        .put(
            "completion_conditions",
            Wire.objects(completionConditions, CompletionCondition::toJson))
        .put("provenance", provenance.toJson())
        .build();
  }

  /** Digest of the immutable contents ({@code fuzegate:task-contract:v1}); the contract_digest. */
  public Digest contractDigest() {
    return Digests.of(DigestDomain.TASK_CONTRACT, toJson());
  }

  public static TaskContract fromFields(Fields f) {
    return new TaskContract(
        new TaskId(f.string("task_id")),
        f.integer("contract_version"),
        new TenantId(f.string("tenant_id")),
        new PrincipalId(f.string("initiating_principal")),
        f.objects("workloads", WorkloadBinding::fromFields),
        f.object("lineage", TaskLineage::fromFields),
        f.enumValue("environment", Environment.class),
        f.string("objective"),
        f.enums("allowed_operations", Operation.class),
        f.enums("prohibited_operations", Operation.class),
        f.objects("resources", ResourceScope::fromFields),
        f.object("destinations", DestinationRules::fromFields),
        f.object("ceilings", TaskCeilings::fromFields),
        f.objects("approval_obligations", ApprovalObligation::fromFields),
        f.object("validity", ValidityWindow::fromFields),
        f.objects("completion_conditions", CompletionCondition::fromFields),
        f.object("provenance", Provenance::fromFields));
  }
}
