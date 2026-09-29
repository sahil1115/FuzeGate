package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ReceiptSource;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import dev.fuzegate.supervisor.kill.KillStore;
import dev.fuzegate.supervisor.kill.TaskStopMonitor;
import dev.fuzegate.testing.DbRole;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 11 task stop semantics (TINV-13): a human's completion or revocation over HTTP racing a
 * dispatch at deterministic barriers. A stop that commits before the fence prevents the dispatch;
 * one that commits after the fence but before the executor's last check stops it there (no effect);
 * one after the last check is in flight and its effect is reported. The supervisor's task-stop
 * report classifies each transition separately, and a configured task-stop policy contains the
 * task's bound runs through the kill path. The task generation and the emergency kill generation
 * stay distinct: no task stop changes the kill switch.
 */
@Tag("TINV-13")
@Tag("AT-TASK-29")
@Tag("AT-TASK-30")
class TaskStopRaceIT {

  private DispatchHarness h;
  private ControlPlane control;
  private ContainmentRig rig;

  @AfterEach
  void close() throws Exception {
    if (rig != null) {
      rig.close();
    }
    if (control != null) {
      control.close();
    }
    if (h != null) {
      h.close();
    }
  }

  private static Map<String, Long> work(JsonObject report) {
    Map<String, Long> counts = new LinkedHashMap<>();
    ((JsonObject) report.get("work").orElseThrow())
        .members()
        .forEach((k, v) -> counts.put(k, ((JsonInteger) v).value()));
    return counts;
  }

  /** Dispatches {@code c} with a barrier at {@code point}; stops the task there; releases. */
  private DispatchResult raced(
      DispatchHarness.Committed c,
      TaskContract task,
      String point,
      FaultingDataSource.Action action,
      String toState)
      throws Exception {
    FaultingDataSource data =
        new FaultingDataSource("executor", h.world.dataSource(DbRole.EXECUTOR));
    FaultingDataSource.Rule barrier = data.schedule(point, action, 1, 1, null);
    RefundDispatcher executor = h.dispatcher(data);
    ExecutorService pool = Executors.newSingleThreadExecutor();
    try {
      Future<DispatchResult> dispatch = pool.submit(() -> executor.dispatch(c.order()));
      assertThat(barrier.awaitReached(60)).isTrue();
      assertThat(control.lifecycle(task, toState, "P11_STOP").statusCode()).isEqualTo(200);
      barrier.release();
      return dispatch.get(60, TimeUnit.SECONDS);
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void completionAndRevocationRacingADispatchAreOrderedByTheFence() throws Exception {
    h = new DispatchHarness("p11_task_race", true);
    control = new ControlPlane(h);
    rig = new ContainmentRig(h);
    TaskStopMonitor monitor = new TaskStopMonitor(rig.store, rig.coordinator, Set.of());
    List<String> orders = h.world.orders(3, 30_000, DispatchHarness.CUSTOMER);
    TaskContract beforeFence = h.task(List.of(orders.get(0)));
    TaskContract afterFence = h.task(List.of(orders.get(1)));
    TaskContract afterCheck = h.task(List.of(orders.get(2)));
    DispatchHarness.Committed a = h.committed(beforeFence, orders.get(0), 1_000, true);
    DispatchHarness.Committed b = h.committed(afterFence, orders.get(1), 1_000, true);
    DispatchHarness.Committed c = h.committed(afterCheck, orders.get(2), 1_000, true);
    long killGeneration = h.world.single("select generation from fuzegate.kill_switches");

    // Completion before the fence: the fence refuses, nothing is sent.
    DispatchResult ra =
        raced(
            a,
            beforeFence,
            "fence_executor_dispatch",
            FaultingDataSource.Action.PAUSE,
            "COMPLETED");
    assertThat(ra)
        .isInstanceOfSatisfying(
            DispatchResult.Refused.class,
            r -> assertThat(r.reason()).isEqualTo(DispatchRefusal.TASK_NOT_ACTIVE));
    assertThat(h.refunds(orders.get(0))).isEmpty();

    // Revocation after the fence's commit: the last check stops it, no effect.
    DispatchResult rb =
        raced(
            b,
            afterFence,
            FaultingDataSource.commitOf("fence_executor_dispatch"),
            FaultingDataSource.Action.PAUSE_AFTER,
            "REVOKED");
    DispatchResult.Dispatched db = (DispatchResult.Dispatched) rb;
    assertThat(db.receipt().outcome()).isEqualTo(ExecutionOutcome.FAILED_NO_EFFECT);
    assertThat(db.receipt().source()).isEqualTo(ReceiptSource.EXECUTOR_PRE_SEND_CHECK);
    assertThat(h.refunds(orders.get(1))).isEmpty();

    // Revocation after the last check: in flight; the provider makes the refund.
    DispatchResult rc =
        raced(c, afterCheck, "presend_check", FaultingDataSource.Action.PAUSE_AFTER, "REVOKED");
    assertThat(((DispatchResult.Dispatched) rc).receipt().outcome())
        .isEqualTo(ExecutionOutcome.SUCCEEDED);
    assertThat(h.refunds(orders.get(2))).hasSize(1);

    // The supervisor's stop reports, each relative to its own transition's commit.
    Map<String, Object> evidence = new LinkedHashMap<>();
    for (Map.Entry<TaskContract, String> e :
        Map.of(
                beforeFence, "queued_prevented",
                afterFence, "stopped_before_send",
                afterCheck, "in_flight_completed_uncancellable")
            .entrySet()) {
      KillStore.TaskStop stop =
          rig.store.task(B2World.TENANT, e.getKey().taskId().value()).orElseThrow();
      Map<String, Long> w =
          work(monitor.workReport(B2World.TENANT, e.getKey().taskId().value(), stop.changedAt()));
      assertThat(w).containsEntry(e.getValue(), 1L).containsEntry("dispatched_after_cut", 0L);
      evidence.put(stop.state() + ":" + e.getValue(), w);
    }
    monitor.run();
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.containment_events where kind = 'TASK_STOP_REPORT'"))
        .isEqualTo(3L);
    // Task generations moved; the emergency kill generation did not.
    assertThat(h.world.single("select generation from fuzegate.kill_switches"))
        .isEqualTo(killGeneration);
    h.world.evidence("task-stop-races", evidence);
  }

  /**
   * A configured task-stop policy (revocation) contains the task's bound runs through the same path
   * as an operator's run kill: the run is revoked (terminal), its workload's egress is cut and it
   * is stopped by the actuator, and the stop report names the contained run.
   */
  @Test
  @Tag("AT-TASK-30")
  void aTaskStopPolicyContainsTheBoundRuns() throws Exception {
    h = new DispatchHarness("p11_task_policy", true);
    control = new ControlPlane(h);
    rig = new ContainmentRig(h);
    TaskStopMonitor monitor = new TaskStopMonitor(rig.store, rig.coordinator, Set.of("REVOKED"));
    List<String> orders = h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed queued = h.committed(task, orders.get(0), 1_000, true);
    assertThat(control.lifecycle(task, "REVOKED", "P11_STOP").statusCode()).isEqualTo(200);
    monitor.run();
    assertThat(
            h.world.query("select status from fuzegate.runs where run_id = ?", DispatchHarness.RUN))
        .containsExactly(Map.of("status", "REVOKED"));
    assertThat(
            h.world.query(
                "select actor_type from fuzegate.containment_events where kind = 'RUN_KILLED'"))
        .containsExactly(Map.of("actor_type", "TASK_POLICY"));
    long deadline = System.nanoTime() + java.time.Duration.ofSeconds(20).toNanos();
    while (rig.actuator.running && System.nanoTime() < deadline) {
      Thread.sleep(100);
    }
    assertThat(rig.actuator.calls)
        .anyMatch(x -> x.startsWith("cut") && x.contains(DispatchHarness.RUN))
        .anyMatch(x -> x.startsWith("stop") && x.contains(DispatchHarness.RUN));
    assertThat(h.dispatcher().dispatch(queued.order())).isInstanceOf(DispatchResult.Refused.class);
    assertThat(h.refunds(orders.get(0))).isEmpty();
    assertThat(
            h.world.query(
                "select detail -> 'contained_runs' -> 0 ->> 'run_id' as run"
                    + " from fuzegate.containment_events where kind = 'TASK_STOP_REPORT'"))
        .containsExactly(Map.of("run", DispatchHarness.RUN));
  }
}
