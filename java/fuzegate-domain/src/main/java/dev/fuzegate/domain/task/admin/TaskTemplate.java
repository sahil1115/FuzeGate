package dev.fuzegate.domain.task.admin;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.TemplateId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import java.util.List;

/**
 * A reviewed, least-privilege task template (TINV-10). Every contract created from it must stay
 * within its bounds; a trusted workflow may activate without a human only inside the narrower
 * {@link Automation} bounds. Templates are written by an administrator outside the agent's reach
 * and stored with their digest; the control service reads them, it never writes them.
 *
 * @param tenant tenant
 * @param id template id
 * @param version template version
 * @param environments environments a contract may name (a set)
 * @param allowedOperations the most a contract may allow (a set)
 * @param resourceKinds resource kinds a contract may scope (a set)
 * @param maxResources the most scope entries a contract may have
 * @param maxCeilings component-wise upper bound of a contract's ceilings
 * @param maxValiditySeconds longest validity window
 * @param requiredObligations approval obligations every contract must carry (at least as strong)
 * @param automation bounds within which a trusted workflow may activate without a human
 */
public record TaskTemplate(
    TenantId tenant,
    TemplateId id,
    long version,
    List<Environment> environments,
    List<Operation> allowedOperations,
    List<ResourceKind> resourceKinds,
    long maxResources,
    TaskCeilings maxCeilings,
    long maxValiditySeconds,
    List<ApprovalObligation> requiredObligations,
    Automation automation) {

  public static final String SCHEMA_VERSION = "fuzegate.task-template.v1";
  private static final long MAX_VALIDITY = 90L * 24 * 3600;

  /**
   * Automation bounds (pre-approved by the template review). Disabled means every contract from the
   * template needs an authorized human to activate it.
   *
   * @param enabled whether a trusted workflow may activate at all
   * @param operations operations a workflow-activated contract may allow (a set)
   * @param environments environments it may name (a set)
   * @param maxCeilings component-wise upper bound of its ceilings
   * @param maxValiditySeconds longest validity window
   * @param maxResources the most scope entries
   */
  public record Automation(
      boolean enabled,
      List<Operation> operations,
      List<Environment> environments,
      TaskCeilings maxCeilings,
      long maxValiditySeconds,
      long maxResources) {

    public static final ObjectSpec SCHEMA =
        ObjectSpec.builder("TemplateAutomation", "Pre-approved automation bounds.")
            .required("enabled", Types.bool("Whether a workflow may activate."))
            .required(
                "operations",
                Types.set(Types.enumOf(Operation.class, "Operation."), 0, 4, "Operations."))
            .required(
                "environments",
                Types.set(Types.enumOf(Environment.class, "Environment."), 0, 3, "Environments."))
            .required("max_ceilings", TaskCeilings.SCHEMA)
            .required("max_validity_seconds", Types.integer(1, MAX_VALIDITY, "Longest validity."))
            .required("max_resources", Types.integer(1, 32, "Most scope entries."))
            .build();

    public Automation {
      operations = Sets.ofEnums(Checks.present(operations, "operations"), "operations");
      environments = Sets.ofEnums(Checks.present(environments, "environments"), "environments");
      Checks.present(maxCeilings, "max_ceilings");
      Checks.range(maxValiditySeconds, 1, MAX_VALIDITY, "max_validity_seconds");
      Checks.range(maxResources, 1, 32, "max_resources");
      Checks.rule(
          !enabled || (!operations.isEmpty() && !environments.isEmpty()),
          "automation",
          "enabled automation names operations and environments");
    }

    public JsonObject toJson() {
      return JsonObject.builder()
          .put("enabled", enabled)
          .put("operations", Wire.enums(operations))
          .put("environments", Wire.enums(environments))
          .put("max_ceilings", maxCeilings.toJson())
          .put("max_validity_seconds", maxValiditySeconds)
          .put("max_resources", maxResources)
          .build();
    }

    public static Automation fromFields(Fields f) {
      return new Automation(
          f.bool("enabled"),
          f.enums("operations", Operation.class),
          f.enums("environments", Environment.class),
          f.object("max_ceilings", TaskCeilings::fromFields),
          f.integer("max_validity_seconds"),
          f.integer("max_resources"));
    }
  }

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("TaskTemplate", "Reviewed least-privilege task template.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("template_id", Types.identifier("Template id."))
          .required("template_version", Types.integer(1, Integer.MAX_VALUE, "Version."))
          .required(
              "environments",
              Types.set(Types.enumOf(Environment.class, "Environment."), 1, 3, "Environments."))
          .required(
              "allowed_operations",
              Types.set(Types.enumOf(Operation.class, "Operation."), 1, 4, "Operations."))
          .required(
              "resource_kinds",
              Types.set(Types.enumOf(ResourceKind.class, "Kind."), 1, 8, "Resource kinds."))
          .required("max_resources", Types.integer(1, 32, "Most scope entries."))
          .required("max_ceilings", TaskCeilings.SCHEMA)
          .required("max_validity_seconds", Types.integer(1, MAX_VALIDITY, "Longest validity."))
          .required(
              "required_obligations",
              Types.set(ApprovalObligation.SCHEMA, 0, 16, "Obligations every contract carries."))
          .required("automation", Automation.SCHEMA)
          .build();

  public TaskTemplate {
    Checks.present(tenant, "tenant_id");
    Checks.present(id, "template_id");
    Checks.range(version, 1, Integer.MAX_VALUE, "template_version");
    environments = Sets.ofEnums(Checks.present(environments, "environments"), "environments");
    allowedOperations =
        Sets.ofEnums(Checks.present(allowedOperations, "allowed_operations"), "allowed_operations");
    resourceKinds = Sets.ofEnums(Checks.present(resourceKinds, "resource_kinds"), "resource_kinds");
    Checks.range(maxResources, 1, 32, "max_resources");
    Checks.present(maxCeilings, "max_ceilings");
    Checks.range(maxValiditySeconds, 1, MAX_VALIDITY, "max_validity_seconds");
    requiredObligations =
        Sets.sortedUnique(
            Checks.present(requiredObligations, "required_obligations"),
            ApprovalObligation::sortKey,
            "required_obligations");
    Checks.present(automation, "automation");
    Checks.rule(
        allowedOperations.containsAll(automation.operations())
            && environments.containsAll(automation.environments())
            && automation.maxResources() <= maxResources
            && automation.maxValiditySeconds() <= maxValiditySeconds
            && Ceilings.violations(automation.maxCeilings(), maxCeilings).isEmpty(),
        "automation",
        "automation bounds must lie within the template bounds");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("tenant_id", tenant.value())
        .put("template_id", id.value())
        .put("template_version", version)
        .put("environments", Wire.enums(environments))
        .put("allowed_operations", Wire.enums(allowedOperations))
        .put("resource_kinds", Wire.enums(resourceKinds))
        .put("max_resources", maxResources)
        .put("max_ceilings", maxCeilings.toJson())
        .put("max_validity_seconds", maxValiditySeconds)
        .put("required_obligations", Wire.objects(requiredObligations, ApprovalObligation::toJson))
        .put("automation", automation.toJson())
        .build();
  }

  public Digest digest() {
    return Digests.of(DigestDomain.TASK_TEMPLATE, toJson());
  }

  public static TaskTemplate fromFields(Fields f) {
    return new TaskTemplate(
        new TenantId(f.string("tenant_id")),
        new TemplateId(f.string("template_id")),
        f.integer("template_version"),
        f.enums("environments", Environment.class),
        f.enums("allowed_operations", Operation.class),
        f.enums("resource_kinds", ResourceKind.class),
        f.integer("max_resources"),
        f.object("max_ceilings", TaskCeilings::fromFields),
        f.integer("max_validity_seconds"),
        f.objects("required_obligations", ApprovalObligation::fromFields),
        f.object("automation", Automation::fromFields));
  }
}
