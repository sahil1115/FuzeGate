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

import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.task.TaskLifecycleEvent;
import dev.fuzegate.domain.action.IllegalTransitionException;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Task lifecycle transitions with actor permissions (ADR-0003, TINV-04, TINV-07). The same table is
 * persisted in {@code fuzegate.task_lifecycle_transitions} (migration V2) and enforced by a
 * database trigger. Agents and models may only create DRAFTs; they can never activate, resume,
 * complete, reopen or otherwise transition a task. Terminal states have no outgoing transitions.
 */
public final class TaskLifecycle {

  public static final Set<TaskLifecycleState> TERMINAL = EnumSet.of(COMPLETED, EXPIRED, REVOKED);

  /**
   * One allowed lifecycle transition.
   *
   * @param from source state; empty for creation
   * @param to target state
   * @param actor actor type allowed
   * @param requirement guard that must hold for this actor
   */
  public record Rule(
      Optional<TaskLifecycleState> from,
      TaskLifecycleState to,
      TaskActorType actor,
      Requirement requirement) {}

  /** Guard requirements. */
  public enum Requirement {
    NONE,
    ACTIVATION_AUTHORIZED,
    AUTHORIZED_AND_FRESHLY_VALIDATED,
    TRUSTED_COMPLETION_EVIDENCE,
    TRUSTED_TIME;

    boolean holds(TaskTransitionContext c) {
      return switch (this) {
        case NONE -> true;
        case ACTIVATION_AUTHORIZED -> c.activationAuthorized();
        case AUTHORIZED_AND_FRESHLY_VALIDATED ->
            c.activationAuthorized() && c.freshValidationPassed();
        case TRUSTED_COMPLETION_EVIDENCE -> c.trustedCompletionEvidence();
        case TRUSTED_TIME -> c.trustedTimeEstablished();
      };
    }
  }

  public static final List<Rule> RULES =
      List.of(
          // Creation: drafts carry no authority, so a model or agent may propose one.
          create(MODEL),
          create(AGENT),
          create(TRUSTED_WORKFLOW),
          create(AUTHORIZED_HUMAN),
          // Activation: a trusted workflow within pre-approved template bounds, or an authorized
          // human.
          rule(DRAFT, ACTIVE, TRUSTED_WORKFLOW, Requirement.ACTIVATION_AUTHORIZED),
          rule(DRAFT, ACTIVE, AUTHORIZED_HUMAN, Requirement.ACTIVATION_AUTHORIZED),
          // Discarding a draft.
          rule(DRAFT, REVOKED, TRUSTED_WORKFLOW, Requirement.NONE),
          rule(DRAFT, REVOKED, AUTHORIZED_HUMAN, Requirement.NONE),
          rule(DRAFT, REVOKED, POLICY, Requirement.NONE),
          rule(DRAFT, REVOKED, SUPERVISOR, Requirement.NONE),
          rule(DRAFT, EXPIRED, SYSTEM_CLOCK, Requirement.TRUSTED_TIME),
          // Pause is narrowing: immediate for humans, the supervisor and incident policy.
          rule(ACTIVE, PAUSED, AUTHORIZED_HUMAN, Requirement.NONE),
          rule(ACTIVE, PAUSED, SUPERVISOR, Requirement.NONE),
          rule(ACTIVE, PAUSED, POLICY, Requirement.NONE),
          // Resume needs trusted authorization and fresh validation (old grants are not revived).
          rule(PAUSED, ACTIVE, AUTHORIZED_HUMAN, Requirement.AUTHORIZED_AND_FRESHLY_VALIDATED),
          rule(PAUSED, ACTIVE, TRUSTED_WORKFLOW, Requirement.AUTHORIZED_AND_FRESHLY_VALIDATED),
          // Completion: trusted business evidence or an authorized human; never the agent.
          rule(ACTIVE, COMPLETED, TRUSTED_WORKFLOW, Requirement.TRUSTED_COMPLETION_EVIDENCE),
          rule(ACTIVE, COMPLETED, AUTHORIZED_HUMAN, Requirement.NONE),
          rule(PAUSED, COMPLETED, TRUSTED_WORKFLOW, Requirement.TRUSTED_COMPLETION_EVIDENCE),
          rule(PAUSED, COMPLETED, AUTHORIZED_HUMAN, Requirement.NONE),
          // Expiry from a trusted clock only.
          rule(ACTIVE, EXPIRED, SYSTEM_CLOCK, Requirement.TRUSTED_TIME),
          rule(PAUSED, EXPIRED, SYSTEM_CLOCK, Requirement.TRUSTED_TIME),
          // Revocation is immediate.
          rule(ACTIVE, REVOKED, AUTHORIZED_HUMAN, Requirement.NONE),
          rule(ACTIVE, REVOKED, SUPERVISOR, Requirement.NONE),
          rule(ACTIVE, REVOKED, POLICY, Requirement.NONE),
          rule(PAUSED, REVOKED, AUTHORIZED_HUMAN, Requirement.NONE),
          rule(PAUSED, REVOKED, SUPERVISOR, Requirement.NONE),
          rule(PAUSED, REVOKED, POLICY, Requirement.NONE));

  private TaskLifecycle() {}

  private static Rule create(TaskActorType actor) {
    return new Rule(Optional.empty(), DRAFT, actor, Requirement.NONE);
  }

  private static Rule rule(
      TaskLifecycleState from,
      TaskLifecycleState to,
      TaskActorType actor,
      Requirement requirement) {
    return new Rule(Optional.of(from), to, actor, requirement);
  }

  /** Only ACTIVE tasks may start new agent effects (TINV-07). */
  public static boolean permitsNewAgentEffects(TaskLifecycleState state) {
    return state == ACTIVE;
  }

  public static boolean isTerminal(TaskLifecycleState state) {
    return TERMINAL.contains(state);
  }

  /** Validates one transition for one actor; throws when not allowed (fail closed). */
  public static Rule require(
      Optional<TaskLifecycleState> from,
      TaskLifecycleState to,
      TaskActorType actor,
      TaskTransitionContext context) {
    if (from.isPresent() && isTerminal(from.get())) {
      throw new IllegalTransitionException(
          "TASK_TERMINAL", "terminal task states cannot be reopened or changed");
    }
    List<Rule> candidates =
        RULES.stream().filter(r -> r.from().equals(from) && r.to() == to).toList();
    if (candidates.isEmpty()) {
      throw new IllegalTransitionException(
          "TASK_TRANSITION_NOT_ALLOWED", from.map(Enum::name).orElse("(none)") + " -> " + to);
    }
    Rule rule =
        candidates.stream()
            .filter(r -> r.actor() == actor)
            .findFirst()
            .orElseThrow(
                () ->
                    new IllegalTransitionException(
                        "TASK_TRANSITION_ACTOR_NOT_ALLOWED",
                        actor + " may not move a task to " + to));
    if (!rule.requirement().holds(context)) {
      throw new IllegalTransitionException(
          "TASK_TRANSITION_GUARD_FAILED", "requirement not met: " + rule.requirement());
    }
    return rule;
  }

  /** Validates a recorded lifecycle event against the rules. */
  public static Rule validate(TaskLifecycleEvent event, TaskTransitionContext context) {
    return require(event.fromState(), event.toState(), event.actor().type(), context);
  }
}
