package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * The actor behind a task creation, change, binding or lifecycle transition. The actor type is a
 * trusted fact recorded by the service that authenticated the actor.
 *
 * @param type actor type
 * @param principal principal or workload identifier; absent only for SYSTEM_CLOCK
 */
public record TaskActor(TaskActorType type, Optional<PrincipalId> principal) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "TaskActor", "Actor behind a task action; principal absent only for SYSTEM_CLOCK.")
          .required("actor_type", Types.enumOf(TaskActorType.class, "Actor type."))
          .optional("principal_id", Types.identifier("Principal or workload identifier."))
          .build();

  public TaskActor {
    Checks.present(type, "actor_type");
    Checks.present(principal, "principal_id");
    Checks.rule(
        (type == TaskActorType.SYSTEM_CLOCK) == principal.isEmpty(),
        "principal_id",
        "principal is required for every actor except SYSTEM_CLOCK");
  }

  public static TaskActor of(TaskActorType type, String principal) {
    return new TaskActor(type, Optional.of(new PrincipalId(principal)));
  }

  public static TaskActor systemClock() {
    return new TaskActor(TaskActorType.SYSTEM_CLOCK, Optional.empty());
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("actor_type", type.wire())
        .putIfPresent("principal_id", principal, p -> new JsonString(p.value()))
        .build();
  }

  public static TaskActor fromFields(Fields f) {
    return new TaskActor(
        f.enumValue("actor_type", TaskActorType.class),
        f.optString("principal_id").map(PrincipalId::new));
  }
}
