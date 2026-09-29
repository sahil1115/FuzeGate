package dev.fuzegate.supervisor.actuator;

import dev.fuzegate.supervisor.kill.Quiescence;
import java.util.Optional;

/**
 * Independent runtime and network containment of agent workloads (Phase 11, ADR-0016). It acts from
 * outside the workload with the supervisor's own platform credential, never through the database or
 * any path the workload can reach, so it still works when the ordinary database path is down. Every
 * result is what the platform answered, and {@link #observe} reads the state back: a request that
 * returned success is never reported as a confirmed stop by itself.
 */
public interface WorkloadActuator {

  /**
   * The workloads a containment applies to: a tenant's, or one run's.
   *
   * @param tenant tenant id
   * @param run run id, for a run-scoped containment
   */
  record Scope(String tenant, Optional<String> run) {}

  /** How an actuator request ended. */
  enum Status {
    /** The platform accepted the change for every matching workload. */
    APPLIED,
    /** No workload matched (nothing was running). */
    NOTHING_MATCHED,
    /** The platform refused the change. */
    REFUSED,
    /** The platform could not be reached or answered unclassifiably. */
    UNREACHABLE,
    /** No actuator is configured. */
    NOT_CONFIGURED
  }

  /**
   * The result of one actuator request.
   *
   * @param status how it ended
   * @param affected workloads the platform accepted the change for
   * @param detail a stable reason code
   */
  record Result(Status status, int affected, String detail) {}

  /**
   * What the platform shows now.
   *
   * @param runtime whether matching workloads still run
   * @param egress whether every remaining matching workload is cut off
   * @param workloads how many matching workloads still exist
   */
  record Observation(Quiescence.RuntimeState runtime, Quiescence.Egress egress, int workloads) {}

  /** Cuts the egress of every matching workload (it no longer matches its allow policy). */
  Result cutEgress(Scope scope);

  /** Stops every matching workload. */
  Result stopWorkload(Scope scope);

  /** Lifts the egress cut of the tenant's remaining workloads (human recovery only). */
  Result restoreEgress(Scope scope);

  /** Reads the matching workloads back. */
  Observation observe(Scope scope);

  /** An actuator for deployments without one: every request is NOT_CONFIGURED. */
  WorkloadActuator NONE =
      new WorkloadActuator() {
        private final Result none = new Result(Status.NOT_CONFIGURED, 0, "NO_ACTUATOR");

        @Override
        public Result cutEgress(Scope scope) {
          return none;
        }

        @Override
        public Result stopWorkload(Scope scope) {
          return none;
        }

        @Override
        public Result restoreEgress(Scope scope) {
          return none;
        }

        @Override
        public Observation observe(Scope scope) {
          return new Observation(
              Quiescence.RuntimeState.NOT_CONFIGURED, Quiescence.Egress.NOT_CONFIGURED, 0);
        }
      };
}
