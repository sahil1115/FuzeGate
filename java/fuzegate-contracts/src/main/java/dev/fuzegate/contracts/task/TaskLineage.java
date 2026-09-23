package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * Task lineage. A top-level task is its own root; successor or child tasks keep the root so
 * aggregate limits can never be reset by starting a new task (TINV-08).
 *
 * @param parent parent (or predecessor) task, if any
 * @param root root task of the lineage
 */
public record TaskLineage(Optional<TaskId> parent, TaskId root) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("TaskLineage", "Parent (if any) and root of the task lineage.")
          .optional("parent_task_id", Types.identifier("Parent or predecessor task."))
          .required("root_task_id", Types.identifier("Root task of the lineage."))
          .build();

  public TaskLineage {
    Checks.present(parent, "parent_task_id");
    Checks.present(root, "root_task_id");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .putIfPresent("parent_task_id", parent, Wire::id)
        .put("root_task_id", root.value())
        .build();
  }

  public static TaskLineage fromFields(Fields f) {
    return new TaskLineage(
        f.optString("parent_task_id").map(TaskId::new), new TaskId(f.string("root_task_id")));
  }
}
