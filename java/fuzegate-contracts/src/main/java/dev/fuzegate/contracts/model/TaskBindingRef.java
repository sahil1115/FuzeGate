package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * The immutable Task Contract version a trusted record is bound to (TINV-11). The mutable lifecycle
 * generation is bound separately wherever it applies, because it changes without a new version.
 *
 * @param taskId task identifier (trusted; never taken from a caller's task_ref)
 * @param contractVersion immutable contract version number
 * @param contractDigest digest of that version's canonical contents
 */
public record TaskBindingRef(TaskId taskId, long contractVersion, Digest contractDigest) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "TaskBindingRef",
              "Trusted binding to one immutable Task Contract version (id, version, digest).")
          .required("task_id", Types.identifier("Task identifier."))
          .required("contract_version", Types.integer(1, Integer.MAX_VALUE, "Contract version."))
          .required("contract_digest", Types.digest("Digest of the contract version contents."))
          .build();

  public TaskBindingRef {
    Checks.present(taskId, "task_id");
    Checks.range(contractVersion, 1, Integer.MAX_VALUE, "contract_version");
    Checks.present(contractDigest, "contract_digest");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("task_id", taskId.value())
        .put("contract_version", contractVersion)
        .put("contract_digest", contractDigest.value())
        .build();
  }

  public static TaskBindingRef fromFields(Fields f) {
    return new TaskBindingRef(
        new TaskId(f.string("task_id")),
        f.integer("contract_version"),
        new Digest(f.string("contract_digest")));
  }
}
