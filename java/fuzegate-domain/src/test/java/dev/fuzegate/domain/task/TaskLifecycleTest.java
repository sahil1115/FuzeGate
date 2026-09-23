package dev.fuzegate.domain.task;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.domain.action.IllegalTransitionException;
import java.util.EnumSet;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Task lifecycle transitions and actor permissions (ADR-0003, TINV-04, TINV-07). AT-TASK-07,
 * AT-TASK-12..15 (rules part; runtime enforcement is Phase 10).
 */
@Tag("AT-TASK-07")
@Tag("AT-TASK-12")
@Tag("AT-TASK-13")
@Tag("AT-TASK-14")
@Tag("AT-TASK-15")
class TaskLifecycleTest {

  private static final TaskTransitionContext ALL =
      new TaskTransitionContext(true, true, true, true);

  private static void denied(
      Optional<TaskLifecycleState> from,
      TaskLifecycleState to,
      TaskActorType actor,
      TaskTransitionContext context) {
    assertThatThrownBy(() -> TaskLifecycle.require(from, to, actor, context))
        .as(from + " -> " + to + " by " + actor)
        .isInstanceOf(IllegalTransitionException.class);
  }

  @Test
  void onlyActiveTasksMayStartNewAgentEffects() {
    for (TaskLifecycleState state : TaskLifecycleState.values()) {
      assertThat(TaskLifecycle.permitsNewAgentEffects(state))
          .as(state.name())
          .isEqualTo(state == TaskLifecycleState.ACTIVE);
    }
  }

  @Test
  void agentsAndModelsCanOnlyDraftNeverActivateResumeCompleteOrRevoke() {
    for (TaskActorType actor : EnumSet.of(TaskActorType.AGENT, TaskActorType.MODEL)) {
      assertThat(TaskLifecycle.require(Optional.empty(), TaskLifecycleState.DRAFT, actor, ALL).to())
          .isEqualTo(TaskLifecycleState.DRAFT);
      for (TaskLifecycleState from : TaskLifecycleState.values()) {
        for (TaskLifecycleState to : TaskLifecycleState.values()) {
          denied(Optional.of(from), to, actor, ALL);
        }
      }
    }
  }

  @Test
  void terminalStatesCanNeverBeReopenedByAnyone() {
    for (TaskLifecycleState terminal : TaskLifecycle.TERMINAL) {
      for (TaskLifecycleState to : TaskLifecycleState.values()) {
        for (TaskActorType actor : TaskActorType.values()) {
          assertThatThrownBy(() -> TaskLifecycle.require(Optional.of(terminal), to, actor, ALL))
              .isInstanceOf(IllegalTransitionException.class)
              .extracting(e -> ((IllegalTransitionException) e).reasonCode())
              .isEqualTo("TASK_TERMINAL");
        }
      }
    }
  }

  @Test
  void activationAndResumeRequireTrustedAuthorizationAndFreshValidation() {
    denied(
        Optional.of(TaskLifecycleState.DRAFT),
        TaskLifecycleState.ACTIVE,
        TaskActorType.AUTHORIZED_HUMAN,
        TaskTransitionContext.NONE);
    assertThat(
            TaskLifecycle.require(
                    Optional.of(TaskLifecycleState.DRAFT),
                    TaskLifecycleState.ACTIVE,
                    TaskActorType.TRUSTED_WORKFLOW,
                    new TaskTransitionContext(true, false, false, false))
                .to())
        .isEqualTo(TaskLifecycleState.ACTIVE);
    denied(
        Optional.of(TaskLifecycleState.PAUSED),
        TaskLifecycleState.ACTIVE,
        TaskActorType.AUTHORIZED_HUMAN,
        new TaskTransitionContext(true, false, false, false));
    denied(
        Optional.of(TaskLifecycleState.PAUSED),
        TaskLifecycleState.ACTIVE,
        TaskActorType.SUPERVISOR,
        ALL);
    assertThat(
            TaskLifecycle.require(
                    Optional.of(TaskLifecycleState.PAUSED),
                    TaskLifecycleState.ACTIVE,
                    TaskActorType.AUTHORIZED_HUMAN,
                    new TaskTransitionContext(true, true, false, false))
                .to())
        .isEqualTo(TaskLifecycleState.ACTIVE);
  }

  @Test
  void completionNeedsTrustedEvidenceOrAnAuthorizedHuman() {
    denied(
        Optional.of(TaskLifecycleState.ACTIVE),
        TaskLifecycleState.COMPLETED,
        TaskActorType.TRUSTED_WORKFLOW,
        TaskTransitionContext.NONE);
    denied(
        Optional.of(TaskLifecycleState.ACTIVE),
        TaskLifecycleState.COMPLETED,
        TaskActorType.AGENT,
        ALL);
    assertThat(
            TaskLifecycle.require(
                    Optional.of(TaskLifecycleState.ACTIVE),
                    TaskLifecycleState.COMPLETED,
                    TaskActorType.TRUSTED_WORKFLOW,
                    new TaskTransitionContext(false, false, true, false))
                .to())
        .isEqualTo(TaskLifecycleState.COMPLETED);
  }

  @Test
  void expiryOnlyFromATrustedClockAndPauseRevokeAreImmediate() {
    denied(
        Optional.of(TaskLifecycleState.ACTIVE),
        TaskLifecycleState.EXPIRED,
        TaskActorType.SYSTEM_CLOCK,
        TaskTransitionContext.NONE);
    denied(
        Optional.of(TaskLifecycleState.ACTIVE),
        TaskLifecycleState.EXPIRED,
        TaskActorType.AUTHORIZED_HUMAN,
        ALL);
    for (TaskActorType actor :
        EnumSet.of(
            TaskActorType.AUTHORIZED_HUMAN, TaskActorType.SUPERVISOR, TaskActorType.POLICY)) {
      assertThat(
              TaskLifecycle.require(
                      Optional.of(TaskLifecycleState.ACTIVE),
                      TaskLifecycleState.PAUSED,
                      actor,
                      TaskTransitionContext.NONE)
                  .to())
          .isEqualTo(TaskLifecycleState.PAUSED);
      assertThat(
              TaskLifecycle.require(
                      Optional.of(TaskLifecycleState.ACTIVE),
                      TaskLifecycleState.REVOKED,
                      actor,
                      TaskTransitionContext.NONE)
                  .to())
          .isEqualTo(TaskLifecycleState.REVOKED);
    }
  }

  @Test
  void recordedEventsAreValidatedAgainstTheRules() {
    assertThat(
            TaskLifecycle.validate(
                    SampleContracts.activation(),
                    new TaskTransitionContext(true, false, false, false))
                .to())
        .isEqualTo(TaskLifecycleState.ACTIVE);
    assertThatThrownBy(
            () -> TaskLifecycle.validate(SampleContracts.activation(), TaskTransitionContext.NONE))
        .isInstanceOf(IllegalTransitionException.class);
  }
}
