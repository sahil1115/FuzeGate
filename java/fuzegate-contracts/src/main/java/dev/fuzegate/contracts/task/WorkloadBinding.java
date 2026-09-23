package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * A workload (and optionally a specific run) the contract authorizes. Runtime assignment still
 * requires a trusted {@link TaskBinding}; this only bounds which bindings may be created.
 *
 * @param workload authorized workload identity
 * @param run specific run, or empty for any run of the workload that is separately bound
 */
public record WorkloadBinding(WorkloadId workload, Optional<RunId> run) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("WorkloadBinding", "Workload (and optional run) the contract authorizes.")
          .required("workload_id", Types.identifier("Authorized workload."))
          .optional("run_id", Types.identifier("Specific run, if restricted."))
          .build();

  public WorkloadBinding {
    Checks.present(workload, "workload_id");
    Checks.present(run, "run_id");
  }

  public String sortKey() {
    return workload.value() + "/" + run.map(RunId::value).orElse("");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("workload_id", workload.value())
        .putIfPresent("run_id", run, Wire::id)
        .build();
  }

  public static WorkloadBinding fromFields(Fields f) {
    return new WorkloadBinding(
        new WorkloadId(f.string("workload_id")), f.optString("run_id").map(RunId::new));
  }
}
