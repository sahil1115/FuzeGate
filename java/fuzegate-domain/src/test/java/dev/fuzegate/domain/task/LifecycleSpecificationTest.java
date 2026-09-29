package dev.fuzegate.domain.task;

import static dev.fuzegate.contracts.model.TaskActorType.AGENT;
import static dev.fuzegate.contracts.model.TaskActorType.AUTHORIZED_HUMAN;
import static dev.fuzegate.contracts.model.TaskActorType.MODEL;
import static dev.fuzegate.contracts.model.TaskActorType.POLICY;
import static dev.fuzegate.contracts.model.TaskActorType.SUPERVISOR;
import static dev.fuzegate.contracts.model.TaskActorType.SYSTEM_CLOCK;
import static dev.fuzegate.contracts.model.TaskActorType.TRUSTED_WORKFLOW;
import static dev.fuzegate.contracts.model.TaskLifecycleState.ACTIVE;
import static dev.fuzegate.contracts.model.TaskLifecycleState.COMPLETED;
import static dev.fuzegate.contracts.model.TaskLifecycleState.DRAFT;
import static dev.fuzegate.contracts.model.TaskLifecycleState.EXPIRED;
import static dev.fuzegate.contracts.model.TaskLifecycleState.PAUSED;
import static dev.fuzegate.contracts.model.TaskLifecycleState.REVOKED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.domain.action.IllegalTransitionException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint A1: the task lifecycle is compared EXHAUSTIVELY with a specification written
 * independently from the ADR-0003 table (plus the two Phase 2 additions recorded there: a trusted
 * workflow may discard a draft, and a trusted clock may expire a draft). Every (from, to, actor)
 * triple outside the specification must be refused, whatever guards hold.
 */
@Tag("AT-TASK-07")
@Tag("TINV-04")
class LifecycleSpecificationTest {

  private record Allowed(
      Optional<TaskLifecycleState> from, TaskLifecycleState to, TaskActorType actor) {}

  private static final TaskTransitionContext ALL_GUARDS =
      new TaskTransitionContext(true, true, true, true);

  /** Written from ADR-0003 "Decision — task lifecycle", not from TaskLifecycle.RULES. */
  private static Set<Allowed> specification() {
    Set<Allowed> spec = new HashSet<>();
    // (none) -> DRAFT: trusted workflow, authorized human, or agent/LLM as proposal only.
    for (TaskActorType a : List.of(TRUSTED_WORKFLOW, AUTHORIZED_HUMAN, AGENT, MODEL)) {
      spec.add(new Allowed(Optional.empty(), DRAFT, a));
    }
    // DRAFT -> ACTIVE: trusted workflow within template bounds, or authorized human.
    add(spec, DRAFT, ACTIVE, TRUSTED_WORKFLOW, AUTHORIZED_HUMAN);
    // ACTIVE -> PAUSED: authorized human, trusted incident policy, supervisor.
    add(spec, ACTIVE, PAUSED, AUTHORIZED_HUMAN, POLICY, SUPERVISOR);
    // PAUSED -> ACTIVE: authorized human or trusted workflow only.
    add(spec, PAUSED, ACTIVE, AUTHORIZED_HUMAN, TRUSTED_WORKFLOW);
    // ACTIVE/PAUSED -> COMPLETED: trusted business evidence (workflow) or authorized human.
    add(spec, ACTIVE, COMPLETED, TRUSTED_WORKFLOW, AUTHORIZED_HUMAN);
    add(spec, PAUSED, COMPLETED, TRUSTED_WORKFLOW, AUTHORIZED_HUMAN);
    // ACTIVE/PAUSED -> EXPIRED: trusted system clock.
    add(spec, ACTIVE, EXPIRED, SYSTEM_CLOCK);
    add(spec, PAUSED, EXPIRED, SYSTEM_CLOCK);
    // any non-terminal -> REVOKED: authorized human, supervisor/kill, policy.
    for (TaskLifecycleState from : List.of(DRAFT, ACTIVE, PAUSED)) {
      add(spec, from, REVOKED, AUTHORIZED_HUMAN, SUPERVISOR, POLICY);
    }
    // Phase 2 additions recorded in ADR-0003: discard a draft; expire a stale draft.
    add(spec, DRAFT, REVOKED, TRUSTED_WORKFLOW);
    add(spec, DRAFT, EXPIRED, SYSTEM_CLOCK);
    return spec;
  }

  private static void add(
      Set<Allowed> spec, TaskLifecycleState from, TaskLifecycleState to, TaskActorType... actors) {
    for (TaskActorType a : actors) {
      spec.add(new Allowed(Optional.of(from), to, a));
    }
  }

  private static boolean permits(Allowed t, TaskTransitionContext context) {
    try {
      TaskLifecycle.require(t.from(), t.to(), t.actor(), context);
      return true;
    } catch (IllegalTransitionException e) {
      return false;
    }
  }

  private static List<Allowed> everyTriple() {
    List<Optional<TaskLifecycleState>> froms = new ArrayList<>();
    froms.add(Optional.empty());
    for (TaskLifecycleState s : TaskLifecycleState.values()) {
      froms.add(Optional.of(s));
    }
    List<Allowed> all = new ArrayList<>();
    for (Optional<TaskLifecycleState> from : froms) {
      for (TaskLifecycleState to : TaskLifecycleState.values()) {
        for (TaskActorType actor : TaskActorType.values()) {
          all.add(new Allowed(from, to, actor));
        }
      }
    }
    return all;
  }

  @Test
  void exactlyTheSpecifiedTransitionsArePermittedWhenTheirGuardsHold() {
    Set<Allowed> spec = specification();
    List<Allowed> triples = everyTriple();
    assertThat(triples).hasSize(7 * 6 * TaskActorType.values().length);
    for (Allowed t : triples) {
      assertThat(permits(t, ALL_GUARDS)).as(t.toString()).isEqualTo(spec.contains(t));
    }
  }

  @Test
  void withoutTrustedFactsNoActivationResumeCompletionByWorkflowOrExpiryHappens() {
    for (Allowed t : specification()) {
      boolean guarded =
          (t.to() == ACTIVE)
              || (t.to() == COMPLETED && t.actor() == TRUSTED_WORKFLOW)
              || t.to() == EXPIRED;
      assertThat(permits(t, TaskTransitionContext.NONE)).as(t.toString()).isEqualTo(!guarded);
    }
  }

  @Test
  void agentsAndModelsAppearOnlyAsDraftProposers() {
    for (Allowed t : everyTriple()) {
      if ((t.actor() == AGENT || t.actor() == MODEL) && permits(t, ALL_GUARDS)) {
        assertThat(t.from()).as(t.toString()).isEmpty();
        assertThat(t.to()).isEqualTo(DRAFT);
      }
    }
  }

  @Test
  void terminalStatesRefuseEveryActorWithAStableReason() {
    for (TaskLifecycleState terminal : List.of(COMPLETED, EXPIRED, REVOKED)) {
      for (TaskLifecycleState to : TaskLifecycleState.values()) {
        for (TaskActorType actor : TaskActorType.values()) {
          assertThatThrownBy(
                  () -> TaskLifecycle.require(Optional.of(terminal), to, actor, ALL_GUARDS))
              .isInstanceOfSatisfying(
                  IllegalTransitionException.class,
                  e -> assertThat(e.reasonCode()).isEqualTo("TASK_TERMINAL"));
        }
      }
    }
  }
}
