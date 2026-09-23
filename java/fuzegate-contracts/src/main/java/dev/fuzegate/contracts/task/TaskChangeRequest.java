package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ChangeRequestId;
import dev.fuzegate.contracts.model.ChangeRequestStatus;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.TextRules;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Instant;

/**
 * Proposed amendment producing the next immutable contract version. It is compare-and-set on the
 * base version, digest and lifecycle generation (TINV-06); approval/activation is a separate,
 * separately authorized act (Phase 7). A request authored by a model or agent is only a draft.
 *
 * @param id change request id
 * @param tenant tenant
 * @param task task
 * @param baseContractVersion version being amended
 * @param baseContractDigest digest of the version being amended
 * @param baseLifecycleGeneration lifecycle generation observed when drafting
 * @param proposedContract proposed next version (version = base + 1)
 * @param requestedBy requesting actor
 * @param reason reason text
 * @param status request status
 * @param createdAt creation time
 */
public record TaskChangeRequest(
    ChangeRequestId id,
    TenantId tenant,
    TaskId task,
    long baseContractVersion,
    Digest baseContractDigest,
    long baseLifecycleGeneration,
    TaskContract proposedContract,
    TaskActor requestedBy,
    String reason,
    ChangeRequestStatus status,
    Instant createdAt) {

  public static final String SCHEMA_VERSION = "fuzegate.task-change-request.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("TaskChangeRequest", "Proposed next contract version (compare-and-set).")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("change_id", Types.identifier("Change request id."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("task_id", Types.identifier("Task."))
          .required("base_contract_version", Types.integer(1, Integer.MAX_VALUE, "Base version."))
          .required("base_contract_digest", Types.digest("Base version digest."))
          .required(
              "base_lifecycle_generation", Types.integer(1, Types.MAX_SAFE, "Base generation."))
          .required("proposed_contract", TaskContract.SCHEMA)
          .required("requested_by", TaskActor.SCHEMA)
          .required("reason", Types.text(1_000, "Reason for the change."))
          .required("status", Types.enumOf(ChangeRequestStatus.class, "Status."))
          .required("created_at", Types.timestamp("Creation time."))
          .build();

  public TaskChangeRequest {
    Checks.present(id, "change_id");
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task_id");
    Checks.range(baseContractVersion, 1, Integer.MAX_VALUE - 1L, "base_contract_version");
    Checks.present(baseContractDigest, "base_contract_digest");
    Checks.range(baseLifecycleGeneration, 1, Types.MAX_SAFE, "base_lifecycle_generation");
    Checks.present(proposedContract, "proposed_contract");
    Checks.same(proposedContract.taskId(), task, "proposed_contract", "must amend the same task");
    Checks.same(proposedContract.tenant(), tenant, "proposed_contract", "must stay in the tenant");
    Checks.rule(
        proposedContract.contractVersion() == baseContractVersion + 1,
        "proposed_contract",
        "proposed version must be exactly base + 1");
    Checks.rule(
        !proposedContract.contractDigest().equals(baseContractDigest),
        "proposed_contract",
        "a change must change the contents");
    Checks.present(requestedBy, "requested_by");
    Checks.present(reason, "reason");
    TextRules.check(reason, "/reason");
    Checks.present(status, "status");
    Timestamps.requireMillis(Checks.present(createdAt, "created_at"), "created_at");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("change_id", id.value())
        .put("tenant_id", tenant.value())
        .put("task_id", task.value())
        .put("base_contract_version", baseContractVersion)
        .put("base_contract_digest", baseContractDigest.value())
        .put("base_lifecycle_generation", baseLifecycleGeneration)
        .put("proposed_contract", proposedContract.toJson())
        .put("requested_by", requestedBy.toJson())
        .put("reason", reason)
        .put("status", status.wire())
        .put("created_at", Timestamps.format(createdAt))
        .build();
  }

  public static TaskChangeRequest fromFields(Fields f) {
    return new TaskChangeRequest(
        new ChangeRequestId(f.string("change_id")),
        new TenantId(f.string("tenant_id")),
        new TaskId(f.string("task_id")),
        f.integer("base_contract_version"),
        new Digest(f.string("base_contract_digest")),
        f.integer("base_lifecycle_generation"),
        f.object("proposed_contract", TaskContract::fromFields),
        f.object("requested_by", TaskActor::fromFields),
        f.string("reason"),
        f.enumValue("status", ChangeRequestStatus.class),
        f.timestamp("created_at"));
  }
}
