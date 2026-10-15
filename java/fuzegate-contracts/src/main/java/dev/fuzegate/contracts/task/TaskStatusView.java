package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Instant;

/**
 * Agent-facing view of one task trusted infrastructure assigned to the caller's run (Phase 15). It
 * is a status report, never authority: the broker re-checks assignment, lifecycle, version and
 * scope on every request, and an agent holding this view cannot activate, broaden, renew or change
 * the task. It carries no contract terms, digest, generation, approval, budget or other task's
 * data.
 *
 * @param taskId assigned task
 * @param state current lifecycle state
 * @param contractVersion current contract version
 * @param environment the contract's environment
 * @param expiresAt end of the contract's validity window
 * @param acceptsActions whether the task is ACTIVE and inside its validity window AND the caller's
 *     authority held when the broker observed it for this response (its workload and run are
 *     active; its tenant is LIVE with a kill lease current at that generation; no restore fence).
 *     An advisory observation, never a grant: a later change is not reflected, every proposal is
 *     decided again, and the lifecycle state is reported unchanged by a kill
 */
public record TaskStatusView(
    TaskId taskId,
    TaskLifecycleState state,
    long contractVersion,
    Environment environment,
    Instant expiresAt,
    boolean acceptsActions) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "TaskStatus",
              "A task assigned to the caller's run; a status report, never proof of authority.")
          .required("task_id", Types.identifier("Assigned task."))
          .required("state", Types.enumOf(TaskLifecycleState.class, "Lifecycle state."))
          .required("contract_version", Types.integer(1, Types.MAX_SAFE, "Current version."))
          .required("environment", Types.enumOf(Environment.class, "Contract environment."))
          .required("expires_at", Types.timestamp("End of the validity window."))
          .required(
              "accepts_actions",
              Types.bool(
                  "ACTIVE, inside its validity window, and authority held when observed for this"
                      + " response (workload and run active; tenant live with a current kill lease;"
                      + " no restore fence). Advisory, not a grant: later changes are not"
                      + " reflected and every proposal is re-decided."))
          .build();

  public TaskStatusView {
    Checks.present(taskId, "task_id");
    Checks.present(state, "state");
    Checks.rule(contractVersion >= 1, "contract_version", "positive");
    Checks.present(environment, "environment");
    Timestamps.requireMillis(Checks.present(expiresAt, "expires_at"), "expires_at");
    Checks.rule(
        !acceptsActions || state == TaskLifecycleState.ACTIVE,
        "accepts_actions",
        "only an ACTIVE task accepts actions");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("task_id", taskId.value())
        .put("state", state.wire())
        .put("contract_version", contractVersion)
        .put("environment", environment.wire())
        .put("expires_at", Timestamps.format(expiresAt))
        .put("accepts_actions", acceptsActions)
        .build();
  }

  public static TaskStatusView fromFields(Fields f) {
    return new TaskStatusView(
        new TaskId(f.string("task_id")),
        f.enumValue("state", TaskLifecycleState.class),
        f.integer("contract_version"),
        f.enumValue("environment", Environment.class),
        f.timestamp("expires_at"),
        f.bool("accepts_actions"));
  }
}
