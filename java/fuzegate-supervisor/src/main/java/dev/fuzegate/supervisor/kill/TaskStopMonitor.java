package dev.fuzegate.supervisor.kill;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Task stop semantics (Phase 11, TINV-13, ADR-0016). For every pause, completion, expiry or
 * revocation it reports, separately and from durable facts relative to the transition's commit
 * time: queued work prevented, work already in flight, cancellation requested or confirmed,
 * uncancellable effects and UNKNOWN outcomes. It releases nothing and erases nothing: dispatch is
 * already denied by the fence (the task is not ACTIVE), queued holds are released by the broker's
 * ordinary sweeper, and UNKNOWN holds stay until reconciliation. When the configured task-stop
 * policy names the state, the task's bound runs are also contained through the same path as an
 * operator's run kill (actor {@code task-policy:<task>}).
 */
public final class TaskStopMonitor implements Runnable {

  private static final Logger LOG = LoggerFactory.getLogger(TaskStopMonitor.class);

  private final KillStore store;
  private final KillCoordinator coordinator;
  private final Set<String> containOn;

  public TaskStopMonitor(KillStore store, KillCoordinator coordinator, Set<String> containOn) {
    this.store = store;
    this.coordinator = coordinator;
    this.containOn = Set.copyOf(containOn);
  }

  @Override
  public void run() {
    List<KillStore.TaskStop> stops;
    try {
      stops = store.unreportedTaskStops(16);
    } catch (SQLException | RuntimeException e) {
      return;
    }
    for (KillStore.TaskStop stop : stops) {
      try {
        report(stop);
      } catch (SQLException | RuntimeException e) {
        LOG.warn("task stop of {} not reported yet", stop.taskId());
      }
    }
  }

  /** The stop report of a task at its current transition, recorded once per generation. */
  void report(KillStore.TaskStop stop) throws SQLException {
    List<JsonValue> contained = new ArrayList<>();
    if (containOn.contains(stop.state())) {
      for (String run : store.boundRuns(stop.tenant(), stop.taskId())) {
        KillCoordinator.Engagement e =
            coordinator.engage(
                "task-policy:" + stop.taskId(),
                new KillCoordinator.KillRequest(
                    stop.tenant(), Optional.of(run), "TASK_STOP_" + stop.state(), false));
        contained.add(
            JsonObject.builder()
                .put("run_id", run)
                .put("kill_id", e.killId())
                .put("outcome", e.outcome())
                .build());
      }
    }
    JsonObject work = workReport(stop.tenant(), stop.taskId(), stop.changedAt());
    JsonObject detail =
        JsonObject.builder()
            .put("lifecycle_state", stop.state())
            .put("lifecycle_generation", stop.generation())
            .put("cut", stop.changedAt().toString())
            .put("work", work)
            .put("contained_runs", new JsonArray(contained))
            .build();
    store.record(
        stop.tenant(),
        null,
        "TASK_STOP_REPORT",
        "TASK",
        stop.taskId(),
        "fuzegate-supervisor",
        "TASK_POLICY",
        "TASK_" + stop.state(),
        CanonicalJson.string(detail));
  }

  /** Work of a task relative to a cut, classified without runtime claims. */
  public JsonObject workReport(String tenant, String task, Instant cut) throws SQLException {
    List<Quiescence.Fact> facts = store.facts(tenant, null, task, cut);
    List<Quiescence.Work> work = new ArrayList<>();
    for (Quiescence.Fact f : facts) {
      work.add(Quiescence.classify(f, cut, Optional.empty()));
    }
    JsonObject full =
        new Quiescence.Report(
                facts,
                work,
                Quiescence.RuntimeState.NOT_CONFIGURED,
                Quiescence.Egress.NOT_CONFIGURED,
                Set.of())
            .toJson();
    JsonObject.Builder b = JsonObject.builder();
    for (String name : List.of("work", "actions", "unresolved_effects", "destinations")) {
      full.get(name).ifPresent(v -> b.put(name, v));
    }
    b.put("task_id", new JsonString(task));
    return b.build();
  }
}
