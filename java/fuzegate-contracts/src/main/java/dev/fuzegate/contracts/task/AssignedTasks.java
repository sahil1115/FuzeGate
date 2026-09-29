package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;

/**
 * The tasks trusted infrastructure assigned to the caller's run, answering {@code GET /v1/tasks}
 * (Phase 15). Only this exact tenant, workload and run's unrevoked bindings are listed, so it never
 * reveals whether any other task exists. Agent SDKs build task handles from it; a handle is a
 * lookup hint and never authority.
 *
 * @param tasks assigned tasks, ordered by task id
 */
public record AssignedTasks(List<TaskStatusView> tasks) {

  public static final String SCHEMA_VERSION = "fuzegate.assigned-tasks.v1";

  /** A run holds few assignments; the bound keeps the answer small. */
  public static final int MAX_TASKS = 16;

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "AssignedTasks", "Tasks assigned to the caller's run by trusted infrastructure.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required(
              "tasks", Types.list(TaskStatusView.SCHEMA, 0, MAX_TASKS, "Assigned tasks by id."))
          .build();

  public AssignedTasks {
    Checks.present(tasks, "tasks");
    Checks.rule(tasks.size() <= MAX_TASKS, "tasks", "at most " + MAX_TASKS);
    tasks = List.copyOf(tasks);
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("tasks", new JsonArray(tasks.stream().<JsonValue>map(TaskStatusView::toJson).toList()))
        .build();
  }

  public static AssignedTasks fromFields(Fields f) {
    return new AssignedTasks(f.objects("tasks", TaskStatusView::fromFields));
  }
}
