package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.EventId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Instant;
import java.util.Optional;

/**
 * Append-only record of one task lifecycle transition. Every transition increments the lifecycle
 * generation by exactly one; creation (no from-state) goes to DRAFT at generation 1. Whether the
 * actor was permitted is decided by the domain lifecycle rules (fuzegate-domain) before recording.
 *
 * @param id event id
 * @param tenant tenant
 * @param task task
 * @param contractVersion contract version current at the transition
 * @param fromState previous state; empty only for creation
 * @param toState new state
 * @param fromGeneration previous generation (0 for creation)
 * @param toGeneration new generation (= fromGeneration + 1)
 * @param actor actor that performed the transition
 * @param reasonCode stable reason code
 * @param evidenceRef trusted evidence reference (e.g. completion evidence), if any
 * @param occurredAt transition time
 */
public record TaskLifecycleEvent(
    EventId id,
    TenantId tenant,
    TaskId task,
    long contractVersion,
    Optional<TaskLifecycleState> fromState,
    TaskLifecycleState toState,
    long fromGeneration,
    long toGeneration,
    TaskActor actor,
    String reasonCode,
    Optional<ExternalRef> evidenceRef,
    Instant occurredAt) {

  public static final String SCHEMA_VERSION = "fuzegate.task-lifecycle-event.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("TaskLifecycleEvent", "Append-only task lifecycle transition.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("event_id", Types.identifier("Event id."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("task_id", Types.identifier("Task."))
          .required("contract_version", Types.integer(1, Integer.MAX_VALUE, "Current version."))
          .optional("from_state", Types.enumOf(TaskLifecycleState.class, "Previous state."))
          .required("to_state", Types.enumOf(TaskLifecycleState.class, "New state."))
          .required("from_generation", Types.integer(0, Types.MAX_SAFE - 1, "Previous generation."))
          .required("to_generation", Types.integer(1, Types.MAX_SAFE, "New generation."))
          .required("actor", TaskActor.SCHEMA)
          .required("reason_code", Types.reasonCode("Stable reason code."))
          .optional("evidence_ref", Types.identifier(128, "Trusted evidence reference."))
          .required("occurred_at", Types.timestamp("Transition time."))
          .build();

  public TaskLifecycleEvent {
    Checks.present(id, "event_id");
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task_id");
    Checks.range(contractVersion, 1, Integer.MAX_VALUE, "contract_version");
    Checks.present(fromState, "from_state");
    Checks.present(toState, "to_state");
    Checks.range(fromGeneration, 0, Types.MAX_SAFE - 1, "from_generation");
    Checks.rule(toGeneration == fromGeneration + 1, "to_generation", "generation increments by 1");
    Checks.rule(
        fromState.isEmpty() == (fromGeneration == 0),
        "from_state",
        "only creation (generation 0) has no from_state");
    if (fromState.isEmpty()) {
      Checks.rule(toState == TaskLifecycleState.DRAFT, "to_state", "tasks are created as DRAFT");
    }
    Checks.present(actor, "actor");
    Checks.rule(
        reasonCode != null && Types.REASON_CODE.matcher(reasonCode).matches(),
        "reason_code",
        "format");
    Checks.present(evidenceRef, "evidence_ref");
    Timestamps.requireMillis(Checks.present(occurredAt, "occurred_at"), "occurred_at");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("event_id", id.value())
        .put("tenant_id", tenant.value())
        .put("task_id", task.value())
        .put("contract_version", contractVersion)
        .putIfPresent("from_state", fromState, s -> new JsonString(s.wire()))
        .put("to_state", toState.wire())
        .put("from_generation", fromGeneration)
        .put("to_generation", toGeneration)
        .put("actor", actor.toJson())
        .put("reason_code", reasonCode)
        .putIfPresent("evidence_ref", evidenceRef, Wire::id)
        .put("occurred_at", Timestamps.format(occurredAt))
        .build();
  }

  public static TaskLifecycleEvent fromFields(Fields f) {
    return new TaskLifecycleEvent(
        new EventId(f.string("event_id")),
        new TenantId(f.string("tenant_id")),
        new TaskId(f.string("task_id")),
        f.integer("contract_version"),
        f.optEnum("from_state", TaskLifecycleState.class),
        f.enumValue("to_state", TaskLifecycleState.class),
        f.integer("from_generation"),
        f.integer("to_generation"),
        f.object("actor", TaskActor::fromFields),
        f.string("reason_code"),
        f.optString("evidence_ref").map(ExternalRef::new),
        f.timestamp("occurred_at"));
  }
}
