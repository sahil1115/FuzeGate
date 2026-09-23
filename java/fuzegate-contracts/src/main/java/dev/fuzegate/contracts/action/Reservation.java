package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.model.ReservationId;
import dev.fuzegate.contracts.model.ReservationState;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Instant;
import java.util.List;

/**
 * Atomic budget reservation for one action (INV-07). Every reservation carries tenant, task and
 * root-lineage dimensions so new versions, runs or retries can never reset task allowances
 * (TINV-08). A HELD_UNKNOWN reservation is never released by expiry.
 *
 * @param id reservation id
 * @param actionId action
 * @param actionDigest action digest
 * @param tenant tenant
 * @param task Task Contract version
 * @param rootTask root of the task lineage
 * @param lines reserved quantities (a set by dimension/key/unit)
 * @param state reservation state
 * @param createdAt creation time
 * @param expiresAt expiry for HELD reservations only
 */
public record Reservation(
    ReservationId id,
    ActionId actionId,
    Digest actionDigest,
    TenantId tenant,
    TaskBindingRef task,
    TaskId rootTask,
    List<ReservationLine> lines,
    ReservationState state,
    Instant createdAt,
    Instant expiresAt) {

  public static final String SCHEMA_VERSION = "fuzegate.reservation.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("Reservation", "Atomic budget reservation (tenant, task, lineage bound).")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("reservation_id", Types.identifier("Reservation id."))
          .required("action_id", Types.identifier("Action id."))
          .required("action_digest", Types.digest("Action digest."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("task", TaskBindingRef.SCHEMA)
          .required("root_task_id", Types.identifier("Root task of the lineage."))
          .required("lines", Types.set(ReservationLine.SCHEMA, 3, 16, "Reserved quantities."))
          .required("state", Types.enumOf(ReservationState.class, "Reservation state."))
          .required("created_at", Types.timestamp("Creation time."))
          .required("expires_at", Types.timestamp("Expiry; ignored for HELD_UNKNOWN."))
          .build();

  public Reservation {
    Checks.present(id, "reservation_id");
    Checks.present(actionId, "action_id");
    Checks.present(actionDigest, "action_digest");
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task");
    Checks.present(rootTask, "root_task_id");
    lines = Sets.sortedUnique(Checks.present(lines, "lines"), ReservationLine::sortKey, "lines");
    List<ReservationDimension> dimensions = lines.stream().map(ReservationLine::dimension).toList();
    for (ReservationDimension required :
        List.of(
            ReservationDimension.TENANT,
            ReservationDimension.TASK,
            ReservationDimension.ROOT_LINEAGE)) {
      Checks.rule(dimensions.contains(required), "lines", "must reserve " + required.wire());
    }
    Checks.rule(lines.size() <= 16, "lines", "at most 16 lines");
    Checks.present(state, "state");
    Timestamps.requireMillis(Checks.present(createdAt, "created_at"), "created_at");
    Timestamps.requireMillis(Checks.present(expiresAt, "expires_at"), "expires_at");
    Checks.rule(expiresAt.isAfter(createdAt), "expires_at", "must expire after creation");
  }

  /** Expiry may release capacity only for HELD reservations; never for HELD_UNKNOWN. */
  public boolean releasableAtExpiry(Instant now) {
    return state == ReservationState.HELD && !now.isBefore(expiresAt);
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("reservation_id", id.value())
        .put("action_id", actionId.value())
        .put("action_digest", actionDigest.value())
        .put("tenant_id", tenant.value())
        .put("task", task.toJson())
        .put("root_task_id", rootTask.value())
        .put("lines", Wire.objects(lines, ReservationLine::toJson))
        .put("state", state.wire())
        .put("created_at", Timestamps.format(createdAt))
        .put("expires_at", Timestamps.format(expiresAt))
        .build();
  }

  public static Reservation fromFields(Fields f) {
    return new Reservation(
        new ReservationId(f.string("reservation_id")),
        new ActionId(f.string("action_id")),
        new Digest(f.string("action_digest")),
        new TenantId(f.string("tenant_id")),
        f.object("task", TaskBindingRef::fromFields),
        new TaskId(f.string("root_task_id")),
        f.objects("lines", ReservationLine::fromFields),
        f.enumValue("state", ReservationState.class),
        f.timestamp("created_at"),
        f.timestamp("expires_at"));
  }
}
