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
 *
 * <p>Kill-aware reporting (ADR-0021 note): {@code accepts_actions} is true only while the task is
 * ACTIVE and inside its validity window AND the caller's authority held when observed ({@link
 * TaskAssignments#currentAuthority}: workload and run ACTIVE, tenant LIVE with a lease current at
 * its generation, no restore fence). The lifecycle state is reported unchanged: a kill never
 * changes it. If the authority read fails, the whole report fails (the caller answers 503); it
 * never falls back to the lifecycle alone.
 *
 * <p>Observation semantics: authority is observed once per report, in one statement, BEFORE the
 * binding and task reads. A change committed before that observation is reported; one committed
 * after it (during the task reads, or before the response is read) is not. The flag is therefore an
 * advisory observation, not a grant and not a promise about the moment the response is read. The
 * action transaction decides every proposal against the state at that time.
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
    // Observed once for the whole report, before the task reads (see the class documentation).
    // current.
    boolean authority = tasks.currentAuthority(run);
    List<TaskStatusView> views = new ArrayList<>();
    for (TaskBinding binding : tasks.bindingsFor(run)) {
      Optional<TaskAssignments.CurrentTask> current = tasks.current(run.tenant(), binding.task());
      if (current.isEmpty()) {
        continue;
      }
      TaskSnapshot s = current.get().snapshot();
      boolean accepts =
          authority
              && s.state() == TaskLifecycleState.ACTIVE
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
