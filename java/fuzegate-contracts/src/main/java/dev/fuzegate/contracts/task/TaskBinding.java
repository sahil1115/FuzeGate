package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.BindingId;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Instant;
import java.util.Optional;

/**
 * Trusted assignment of a task to one workload run (TINV-05). Only a trusted workflow or an
 * authorized human can create one; an agent's task_ref is merely a hint checked against these.
 *
 * @param id binding id
 * @param tenant tenant
 * @param task assigned task
 * @param workload workload
 * @param run run
 * @param initiatingPrincipal principal on whose behalf the run acts
 * @param environment environment of the run
 * @param boundBy trusted actor that created the binding
 * @param boundAt creation time
 * @param expiresAt optional binding expiry
 */
public record TaskBinding(
    BindingId id,
    TenantId tenant,
    TaskId task,
    WorkloadId workload,
    RunId run,
    PrincipalId initiatingPrincipal,
    Environment environment,
    TaskActor boundBy,
    Instant boundAt,
    Optional<Instant> expiresAt) {

  public static final String SCHEMA_VERSION = "fuzegate.task-binding.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("TaskBinding", "Trusted assignment of a task to one workload run.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("binding_id", Types.identifier("Binding id."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("task_id", Types.identifier("Assigned task."))
          .required("workload_id", Types.identifier("Workload."))
          .required("run_id", Types.identifier("Run."))
          .required("initiating_principal", Types.identifier("Initiating principal."))
          .required("environment", Types.enumOf(Environment.class, "Run environment."))
          .required("bound_by", TaskActor.SCHEMA)
          .required("bound_at", Types.timestamp("Creation time."))
          .optional("expires_at", Types.timestamp("Binding expiry."))
          .build();

  public TaskBinding {
    Checks.present(id, "binding_id");
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task_id");
    Checks.present(workload, "workload_id");
    Checks.present(run, "run_id");
    Checks.present(initiatingPrincipal, "initiating_principal");
    Checks.present(environment, "environment");
    Checks.present(boundBy, "bound_by");
    Checks.rule(
        boundBy.type() == TaskActorType.TRUSTED_WORKFLOW
            || boundBy.type() == TaskActorType.AUTHORIZED_HUMAN,
        "bound_by",
        "only a trusted workflow or an authorized human can assign a task");
    Timestamps.requireMillis(Checks.present(boundAt, "bound_at"), "bound_at");
    Checks.present(expiresAt, "expires_at");
    expiresAt.ifPresent(
        e -> {
          Timestamps.requireMillis(e, "expires_at");
          Checks.rule(e.isAfter(boundAt), "expires_at", "must expire after binding");
        });
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("binding_id", id.value())
        .put("tenant_id", tenant.value())
        .put("task_id", task.value())
        .put("workload_id", workload.value())
        .put("run_id", run.value())
        .put("initiating_principal", initiatingPrincipal.value())
        .put("environment", environment.wire())
        .put("bound_by", boundBy.toJson())
        .put("bound_at", Timestamps.format(boundAt))
        .putIfPresent("expires_at", expiresAt, e -> new JsonString(Timestamps.format(e)))
        .build();
  }

  public static TaskBinding fromFields(Fields f) {
    return new TaskBinding(
        new BindingId(f.string("binding_id")),
        new TenantId(f.string("tenant_id")),
        new TaskId(f.string("task_id")),
        new WorkloadId(f.string("workload_id")),
        new RunId(f.string("run_id")),
        new PrincipalId(f.string("initiating_principal")),
        f.enumValue("environment", Environment.class),
        f.object("bound_by", TaskActor::fromFields),
        f.timestamp("bound_at"),
        f.optTimestamp("expires_at"));
  }
}
