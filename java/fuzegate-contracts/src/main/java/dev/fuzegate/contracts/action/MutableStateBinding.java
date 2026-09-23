package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;

/**
 * Mutable security state an approval or execution is bound to. Any change (resource version,
 * policy/obligation revision, risk revision, kill generation, task lifecycle generation) produces a
 * different envelope digest and therefore voids the binding (INV-06, TINV-11).
 *
 * @param resourceVersions authoritative versions of every target (a set)
 * @param policy policy bundle and obligation revision
 * @param riskRevision trusted risk-signal revision
 * @param killGeneration tenant/run kill generation
 * @param taskLifecycleGeneration current task lifecycle generation
 */
public record MutableStateBinding(
    List<ResourceVersion> resourceVersions,
    PolicyRef policy,
    long riskRevision,
    long killGeneration,
    long taskLifecycleGeneration) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("MutableStateBinding", "Mutable security state bound by an envelope.")
          .required(
              "resource_versions", Types.set(ResourceVersion.SCHEMA, 1, 16, "Target versions."))
          .required("policy", PolicyRef.SCHEMA)
          .required("risk_revision", Types.nonNegative("Risk revision."))
          .required("kill_generation", Types.nonNegative("Kill generation."))
          .required(
              "task_lifecycle_generation", Types.integer(1, Types.MAX_SAFE, "Task generation."))
          .build();

  public MutableStateBinding {
    resourceVersions =
        Sets.sortedUnique(
            Checks.present(resourceVersions, "resource_versions"),
            v -> v.resource().sortKey(),
            "resource_versions");
    Checks.rule(!resourceVersions.isEmpty(), "resource_versions", "at least one version");
    Checks.present(policy, "policy");
    Checks.range(riskRevision, 0, Types.MAX_SAFE, "risk_revision");
    Checks.range(killGeneration, 0, Types.MAX_SAFE, "kill_generation");
    Checks.range(taskLifecycleGeneration, 1, Types.MAX_SAFE, "task_lifecycle_generation");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("resource_versions", Wire.objects(resourceVersions, ResourceVersion::toJson))
        .put("policy", policy.toJson())
        .put("risk_revision", riskRevision)
        .put("kill_generation", killGeneration)
        .put("task_lifecycle_generation", taskLifecycleGeneration)
        .build();
  }

  public static MutableStateBinding fromFields(Fields f) {
    return new MutableStateBinding(
        f.objects("resource_versions", ResourceVersion::fromFields),
        f.object("policy", PolicyRef::fromFields),
        f.integer("risk_revision"),
        f.integer("kill_generation"),
        f.integer("task_lifecycle_generation"));
  }
}
