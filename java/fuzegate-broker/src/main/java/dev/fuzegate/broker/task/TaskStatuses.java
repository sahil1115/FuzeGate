package dev.fuzegate.broker.task;

import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.task.AssignedTasks;
import dev.fuzegate.contracts.task.TaskBinding;
import dev.fuzegate.contracts.task.TaskStatusView;
import dev.fuzegate.domain.task.TaskReferenceResolver.TaskSnapshot;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/**
 * Agent-facing assigned-task status (Phase 15, {@code GET /v1/tasks}). It lists only the unrevoked
 * bindings stored for exactly the caller's tenant, workload and run, with each task's current
 * trusted lifecycle state, so it never reveals whether another task exists. It reads; it changes no
 * task, binding, approval or budget, and the view grants nothing: every proposal is decided again.
 */
public final class TaskStatuses {

  private final TaskAssignments tasks;
  private final Clock clock;

  public TaskStatuses(TaskAssignments tasks, Clock clock) {
    this.tasks = tasks;
    this.clock = clock;
  }

  public AssignedTasks assigned(AuthenticatedRun run) {
    Instant now = clock.instant();
    List<TaskStatusView> views = new ArrayList<>();
    for (TaskBinding binding : tasks.bindingsFor(run)) {
      Optional<TaskAssignments.CurrentTask> current = tasks.current(run.tenant(), binding.task());
      if (current.isEmpty()) {
        continue;
      }
      TaskSnapshot s = current.get().snapshot();
      boolean accepts =
          s.state() == TaskLifecycleState.ACTIVE
              && !now.isBefore(s.notBefore())
              && now.isBefore(s.expiresAt());
      views.add(
          new TaskStatusView(
              s.task(), s.state(), s.contractVersion(), s.environment(), s.expiresAt(), accepts));
    }
    views.sort(Comparator.comparing(v -> v.taskId().value()));
    return new AssignedTasks(
        views.size() > AssignedTasks.MAX_TASKS ? views.subList(0, AssignedTasks.MAX_TASKS) : views);
  }
}
