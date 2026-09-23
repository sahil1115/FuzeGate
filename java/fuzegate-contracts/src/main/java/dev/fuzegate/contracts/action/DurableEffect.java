package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.EffectId;
import dev.fuzegate.contracts.model.EffectStatus;
import dev.fuzegate.contracts.model.Quantity;
import dev.fuzegate.contracts.model.ReceiptId;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Instant;

/**
 * Entry in the authoritative side-effect ledger (Phase 6): cumulative effects are computed from
 * these entries, never from model summaries or tool names.
 *
 * @param id effect id
 * @param tenant tenant
 * @param task Task Contract version
 * @param rootTask root of the task lineage
 * @param actionId action
 * @param receipt receipt the effect was recorded from
 * @param effectClass effect class (semantic capability)
 * @param target affected resource
 * @param quantity effect size
 * @param reversibility reversibility
 * @param status CONFIRMED, UNKNOWN or CONFIRMED_NONE
 * @param recordedAt recording time
 */
public record DurableEffect(
    EffectId id,
    TenantId tenant,
    TaskBindingRef task,
    TaskId rootTask,
    ActionId actionId,
    ReceiptId receipt,
    Capability effectClass,
    ResourceRef target,
    Quantity quantity,
    Reversibility reversibility,
    EffectStatus status,
    Instant recordedAt) {

  public static final String SCHEMA_VERSION = "fuzegate.durable-effect.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("DurableEffect", "Authoritative side-effect ledger entry.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("effect_id", Types.identifier("Effect id."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("task", TaskBindingRef.SCHEMA)
          .required("root_task_id", Types.identifier("Root task of the lineage."))
          .required("action_id", Types.identifier("Action id."))
          .required("receipt_id", Types.identifier("Receipt id."))
          .required("effect_class", Types.enumOf(Capability.class, "Effect class."))
          .required("target", ResourceRef.SCHEMA)
          .required("quantity", Quantity.SCHEMA)
          .required("reversibility", Types.enumOf(Reversibility.class, "Reversibility."))
          .required("status", Types.enumOf(EffectStatus.class, "Effect status."))
          .required("recorded_at", Types.timestamp("Recording time."))
          .build();

  public DurableEffect {
    Checks.present(id, "effect_id");
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task");
    Checks.present(rootTask, "root_task_id");
    Checks.present(actionId, "action_id");
    Checks.present(receipt, "receipt_id");
    Checks.present(effectClass, "effect_class");
    Checks.present(target, "target");
    Checks.present(quantity, "quantity");
    Checks.present(reversibility, "reversibility");
    Checks.present(status, "status");
    Timestamps.requireMillis(Checks.present(recordedAt, "recorded_at"), "recorded_at");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("effect_id", id.value())
        .put("tenant_id", tenant.value())
        .put("task", task.toJson())
        .put("root_task_id", rootTask.value())
        .put("action_id", actionId.value())
        .put("receipt_id", receipt.value())
        .put("effect_class", effectClass.wire())
        .put("target", target.toJson())
        .put("quantity", quantity.toJson())
        .put("reversibility", reversibility.wire())
        .put("status", status.wire())
        .put("recorded_at", Timestamps.format(recordedAt))
        .build();
  }

  public static DurableEffect fromFields(Fields f) {
    return new DurableEffect(
        new EffectId(f.string("effect_id")),
        new TenantId(f.string("tenant_id")),
        f.object("task", TaskBindingRef::fromFields),
        new TaskId(f.string("root_task_id")),
        new ActionId(f.string("action_id")),
        new ReceiptId(f.string("receipt_id")),
        f.enumValue("effect_class", Capability.class),
        f.object("target", ResourceRef::fromFields),
        f.object("quantity", Quantity::fromFields),
        f.enumValue("reversibility", Reversibility.class),
        f.enumValue("status", EffectStatus.class),
        f.timestamp("recorded_at"));
  }
}
