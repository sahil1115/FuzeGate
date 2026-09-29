package dev.fuzegate.domain.task;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.BindingId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.TaskBinding;
import dev.fuzegate.domain.task.TaskReferenceResolver.Rejected;
import dev.fuzegate.domain.task.TaskReferenceResolver.Resolution;
import dev.fuzegate.domain.task.TaskReferenceResolver.Resolved;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;
import dev.fuzegate.domain.task.TaskReferenceResolver.TaskSnapshot;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Caller task references are lookup hints; assignment comes from trusted bindings and trusted task
 * state; every failure is closed (TINV-01, TINV-05, TINV-07). AT-TASK-01, AT-TASK-08, AT-TASK-09,
 * AT-TASK-12, AT-TASK-26 (rules part; runtime wiring is Phase 10, executor re-check Phase 8).
 */
@Tag("AT-TASK-01")
@Tag("AT-TASK-08")
@Tag("AT-TASK-09")
@Tag("AT-TASK-26")
class TaskReferenceResolverTest {

  private static final Instant NOW = SampleContracts.T0;
  private static final TaskId TASK_A = SampleContracts.TASK_A;
  private static final TaskId TASK_OTHER = new TaskId("task-refund-cust-b-0002");
  private static final RunContext RUN =
      new RunContext(
          SampleContracts.TENANT,
          SampleContracts.WORKLOAD,
          SampleContracts.RUN,
          SampleContracts.INITIATOR,
          Environment.SANDBOX);

  private static TaskSnapshot snapshot(
      TaskId task, TenantId tenant, TaskLifecycleState state, Environment env) {
    return new TaskSnapshot(
        task,
        tenant,
        state,
        2,
        1,
        SampleContracts.taskContract().contractDigest(),
        env,
        Instant.parse("2026-09-23T00:00:00.000Z"),
        Instant.parse("2026-09-30T00:00:00.000Z"));
  }

  private static TaskBinding binding(
      TaskId task, TenantId tenant, WorkloadId workload, RunId run, Environment env) {
    return new TaskBinding(
        new BindingId("bind-" + task.value()),
        tenant,
        task,
        workload,
        run,
        SampleContracts.INITIATOR,
        env,
        TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, "wf-ticket-triage"),
        NOW.minusSeconds(60),
        Optional.empty());
  }

  private static final Map<TaskId, TaskSnapshot> STATE =
      Map.of(
          TASK_A,
              snapshot(
                  TASK_A, SampleContracts.TENANT, TaskLifecycleState.ACTIVE, Environment.SANDBOX),
          TASK_OTHER,
              snapshot(
                  TASK_OTHER,
                  SampleContracts.TENANT,
                  TaskLifecycleState.ACTIVE,
                  Environment.SANDBOX));

  private static Resolution resolve(
      Optional<TaskId> hint, List<TaskBinding> bindings, Map<TaskId, TaskSnapshot> state) {
    return TaskReferenceResolver.resolve(
        hint, RUN, bindings, id -> Optional.ofNullable(state.get(id)), NOW);
  }

  private static TaskRejection rejection(Resolution resolution) {
    assertThat(resolution).isInstanceOf(Rejected.class);
    return ((Rejected) resolution).reason();
  }

  private static final TaskBinding ASSIGNED_A =
      binding(
          TASK_A,
          SampleContracts.TENANT,
          SampleContracts.WORKLOAD,
          SampleContracts.RUN,
          Environment.SANDBOX);

  @Test
  void assignedActiveTaskResolvesToTheTrustedVersionAndGeneration() {
    Resolution resolution = resolve(Optional.of(TASK_A), List.of(ASSIGNED_A), STATE);
    assertThat(resolution).isInstanceOf(Resolved.class);
    Resolved resolved = (Resolved) resolution;
    assertThat(resolved.binding()).isEqualTo(SampleContracts.taskRef());
    assertThat(resolved.lifecycleGeneration()).isEqualTo(2);
    assertThat(resolve(Optional.empty(), List.of(ASSIGNED_A), STATE)).isEqualTo(resolution);
  }

  @Test
  void missingAssignmentNeverMeansUnrestricted() {
    assertThat(rejection(resolve(Optional.empty(), List.of(), STATE)))
        .isEqualTo(TaskRejection.TASK_MISSING);
    assertThat(rejection(resolve(Optional.of(TASK_A), List.of(), STATE)))
        .isEqualTo(TaskRejection.TASK_NOT_ASSIGNED);
  }

  @Test
  void anotherTaskInTheSameTenantCannotBeSelectedByHint() {
    assertThat(rejection(resolve(Optional.of(TASK_OTHER), List.of(ASSIGNED_A), STATE)))
        .isEqualTo(TaskRejection.TASK_NOT_ASSIGNED);
  }

  @Test
  void bindingsForOtherWorkloadsRunsOrTenantsConferNothing() {
    List<TaskBinding> foreign =
        List.of(
            binding(
                TASK_A,
                SampleContracts.TENANT,
                new WorkloadId("wl-other"),
                SampleContracts.RUN,
                Environment.SANDBOX),
            binding(
                TASK_A,
                SampleContracts.TENANT,
                SampleContracts.WORKLOAD,
                new RunId("run-other"),
                Environment.SANDBOX),
            binding(
                TASK_A,
                new TenantId("tenant-other"),
                SampleContracts.WORKLOAD,
                SampleContracts.RUN,
                Environment.SANDBOX));
    for (TaskBinding b : foreign) {
      assertThat(rejection(resolve(Optional.of(TASK_A), List.of(b), STATE)))
          .isEqualTo(TaskRejection.TASK_NOT_ASSIGNED);
    }
    Map<TaskId, TaskSnapshot> foreignTask =
        Map.of(
            TASK_A,
            snapshot(
                TASK_A,
                new TenantId("tenant-other"),
                TaskLifecycleState.ACTIVE,
                Environment.SANDBOX));
    assertThat(rejection(resolve(Optional.of(TASK_A), List.of(ASSIGNED_A), foreignTask)))
        .isEqualTo(TaskRejection.TASK_NOT_ASSIGNED);
  }

  @Test
  void aBindingForAnotherInitiatingUserConfersNothing() {
    TaskBinding otherUser =
        new TaskBinding(
            new BindingId("bind-other-user"),
            SampleContracts.TENANT,
            TASK_A,
            SampleContracts.WORKLOAD,
            SampleContracts.RUN,
            new PrincipalId("user-other"),
            Environment.SANDBOX,
            TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, "wf-ticket-triage"),
            NOW.minusSeconds(60),
            Optional.empty());
    assertThat(rejection(resolve(Optional.of(TASK_A), List.of(otherUser), STATE)))
        .isEqualTo(TaskRejection.TASK_NOT_ASSIGNED);
  }

  @Test
  void environmentMismatchIsDenied() {
    TaskBinding production =
        binding(
            TASK_A,
            SampleContracts.TENANT,
            SampleContracts.WORKLOAD,
            SampleContracts.RUN,
            Environment.PRODUCTION);
    assertThat(rejection(resolve(Optional.of(TASK_A), List.of(production), STATE)))
        .isEqualTo(TaskRejection.TASK_ENVIRONMENT_MISMATCH);
    Map<TaskId, TaskSnapshot> productionTask =
        Map.of(
            TASK_A,
            snapshot(
                TASK_A, SampleContracts.TENANT, TaskLifecycleState.ACTIVE, Environment.PRODUCTION));
    assertThat(rejection(resolve(Optional.of(TASK_A), List.of(ASSIGNED_A), productionTask)))
        .isEqualTo(TaskRejection.TASK_ENVIRONMENT_MISMATCH);
  }

  @Test
  void onlyActiveTasksInsideTheirValidityWindowResolve() {
    for (TaskLifecycleState state : TaskLifecycleState.values()) {
      if (state == TaskLifecycleState.ACTIVE) {
        continue;
      }
      Map<TaskId, TaskSnapshot> inactive =
          Map.of(TASK_A, snapshot(TASK_A, SampleContracts.TENANT, state, Environment.SANDBOX));
      assertThat(rejection(resolve(Optional.of(TASK_A), List.of(ASSIGNED_A), inactive)))
          .isEqualTo(TaskRejection.TASK_NOT_ACTIVE);
    }
    Resolution late =
        TaskReferenceResolver.resolve(
            Optional.of(TASK_A),
            RUN,
            List.of(ASSIGNED_A),
            id -> Optional.ofNullable(STATE.get(id)),
            Instant.parse("2026-09-30T00:00:00.000Z"));
    assertThat(rejection(late)).isEqualTo(TaskRejection.TASK_NOT_ACTIVE);
  }

  @Test
  void ambiguousAssignmentWithoutAHintIsDenied() {
    TaskBinding second =
        binding(
            TASK_OTHER,
            SampleContracts.TENANT,
            SampleContracts.WORKLOAD,
            SampleContracts.RUN,
            Environment.SANDBOX);
    assertThat(rejection(resolve(Optional.empty(), List.of(ASSIGNED_A, second), STATE)))
        .isEqualTo(TaskRejection.TASK_MISSING);
    assertThat(resolve(Optional.of(TASK_OTHER), List.of(ASSIGNED_A, second), STATE))
        .isInstanceOf(Resolved.class);
  }

  @Test
  void agentFacingCodesNeverRevealWhetherAnotherTaskExists() {
    assertThat(TaskRejection.TASK_NOT_ASSIGNED.agentFacingCode())
        .isEqualTo(TaskRejection.TASK_MISSING.agentFacingCode());
  }

  @Test
  void boundAuthorityGoesStaleOnAmendmentPauseOrGenerationChange() {
    TaskBindingRef bound = SampleContracts.taskRef();
    TaskSnapshot current = STATE.get(TASK_A);
    assertThat(TaskReferenceResolver.checkCurrent(bound, 2, current, NOW)).isEmpty();
    assertThat(TaskReferenceResolver.checkCurrent(bound, 1, current, NOW))
        .contains(TaskRejection.TASK_GENERATION_STALE);
    TaskSnapshot amended =
        new TaskSnapshot(
            TASK_A,
            current.tenant(),
            TaskLifecycleState.ACTIVE,
            3,
            2,
            new Digest("sha256:" + "e".repeat(64)),
            current.environment(),
            current.notBefore(),
            current.expiresAt());
    assertThat(TaskReferenceResolver.checkCurrent(bound, 2, amended, NOW))
        .contains(TaskRejection.TASK_VERSION_STALE);
    TaskSnapshot paused =
        new TaskSnapshot(
            TASK_A,
            current.tenant(),
            TaskLifecycleState.PAUSED,
            3,
            1,
            current.contractDigest(),
            current.environment(),
            current.notBefore(),
            current.expiresAt());
    assertThat(TaskReferenceResolver.checkCurrent(bound, 2, paused, NOW))
        .contains(TaskRejection.TASK_NOT_ACTIVE);
  }
}
