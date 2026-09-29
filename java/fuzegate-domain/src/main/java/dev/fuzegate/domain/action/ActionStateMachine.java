package dev.fuzegate.domain.action;

import static dev.fuzegate.contracts.model.ActionState.AWAITING_APPROVAL;
import static dev.fuzegate.contracts.model.ActionState.CANCELLED;
import static dev.fuzegate.contracts.model.ActionState.CANCEL_REQUESTED;
import static dev.fuzegate.contracts.model.ActionState.DENIED;
import static dev.fuzegate.contracts.model.ActionState.DISPATCHING;
import static dev.fuzegate.contracts.model.ActionState.FAILED_NO_EFFECT;
import static dev.fuzegate.contracts.model.ActionState.INTENT_COMMITTED;
import static dev.fuzegate.contracts.model.ActionState.PROPOSED;
import static dev.fuzegate.contracts.model.ActionState.READY;
import static dev.fuzegate.contracts.model.ActionState.RECONCILED;
import static dev.fuzegate.contracts.model.ActionState.RESERVED;
import static dev.fuzegate.contracts.model.ActionState.SUCCEEDED;
import static dev.fuzegate.contracts.model.ActionState.UNKNOWN;
import static dev.fuzegate.contracts.model.ActionState.VALIDATED;
import static dev.fuzegate.domain.action.ActionActor.APPROVAL_SERVICE;
import static dev.fuzegate.domain.action.ActionActor.BROKER;
import static dev.fuzegate.domain.action.ActionActor.EXECUTOR;
import static dev.fuzegate.domain.action.ActionActor.EXPIRY_TIMER;
import static dev.fuzegate.domain.action.ActionActor.RECONCILER;
import static dev.fuzegate.domain.action.ActionActor.SUPERVISOR;

import dev.fuzegate.contracts.model.ActionState;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The single persisted action state machine (source plan section 6, ADR-0003). The same table is
 * persisted in {@code fuzegate.action_state_transitions} (migration V2) and enforced by a database
 * trigger; {@code PersistedStateMachineIT} proves the two are identical.
 *
 * <p>Key rules: only INTENT_COMMITTED work with a fenced claim and a permitting dispatch guard can
 * reach DISPATCHING; CANCEL_REQUESTED exists only after a dispatch claim (cancellation before the
 * claim ends directly in CANCELLED); UNKNOWN can only leave through RECONCILED with authoritative
 * evidence; the expiry timer can never act once intent is committed, so time can never turn UNKNOWN
 * into a safe failure.
 */
public final class ActionStateMachine {

  public static final Set<ActionState> TERMINAL =
      EnumSet.of(DENIED, SUCCEEDED, FAILED_NO_EFFECT, CANCELLED, RECONCILED);

  public static final List<Transition> TRANSITIONS =
      List.of(
          t(PROPOSED, VALIDATED, Set.of(BROKER), Guard.NONE, ReservationEffect.NONE),
          t(PROPOSED, DENIED, Set.of(BROKER), Guard.NONE, ReservationEffect.NONE),
          t(VALIDATED, AWAITING_APPROVAL, Set.of(BROKER), Guard.NONE, ReservationEffect.NONE),
          t(VALIDATED, READY, Set.of(BROKER), Guard.NONE, ReservationEffect.NONE),
          t(VALIDATED, DENIED, Set.of(BROKER), Guard.NONE, ReservationEffect.NONE),
          t(AWAITING_APPROVAL, READY, Set.of(BROKER), Guard.NONE, ReservationEffect.NONE),
          t(
              AWAITING_APPROVAL,
              DENIED,
              Set.of(BROKER, APPROVAL_SERVICE, EXPIRY_TIMER),
              Guard.NONE,
              ReservationEffect.NONE),
          t(
              AWAITING_APPROVAL,
              CANCELLED,
              // Phase 7: the requester may withdraw a pending approval through the control plane.
              Set.of(BROKER, SUPERVISOR, APPROVAL_SERVICE),
              Guard.NONE,
              ReservationEffect.NONE),
          t(READY, RESERVED, Set.of(BROKER), Guard.NONE, ReservationEffect.HOLD),
          t(READY, DENIED, Set.of(BROKER), Guard.NONE, ReservationEffect.NONE),
          t(
              READY,
              CANCELLED,
              Set.of(BROKER, SUPERVISOR, EXPIRY_TIMER),
              Guard.NONE,
              ReservationEffect.NONE),
          t(RESERVED, INTENT_COMMITTED, Set.of(BROKER), Guard.NONE, ReservationEffect.NONE),
          t(RESERVED, DENIED, Set.of(BROKER), Guard.NONE, ReservationEffect.RELEASE),
          t(
              RESERVED,
              CANCELLED,
              Set.of(BROKER, SUPERVISOR, EXPIRY_TIMER),
              Guard.NONE,
              ReservationEffect.RELEASE),
          t(
              INTENT_COMMITTED,
              DISPATCHING,
              Set.of(EXECUTOR),
              Guard.DISPATCH_PERMITTED_AND_FENCED,
              ReservationEffect.NONE),
          // The executor's claim is the atomic INTENT_COMMITTED -> DISPATCHING compare-and-set, so
          // a
          // cancellation that wins that race can end directly: nothing can have been sent.
          t(
              INTENT_COMMITTED,
              CANCELLED,
              Set.of(BROKER, SUPERVISOR),
              Guard.NO_EFFECT_ESTABLISHED,
              ReservationEffect.RELEASE),
          t(DISPATCHING, SUCCEEDED, Set.of(EXECUTOR), Guard.NONE, ReservationEffect.SETTLE),
          t(
              DISPATCHING,
              FAILED_NO_EFFECT,
              Set.of(EXECUTOR),
              Guard.NO_EFFECT_ESTABLISHED,
              ReservationEffect.RELEASE),
          t(
              DISPATCHING,
              UNKNOWN,
              Set.of(EXECUTOR, RECONCILER),
              Guard.NONE,
              ReservationEffect.HOLD_UNKNOWN),
          t(
              DISPATCHING,
              CANCEL_REQUESTED,
              Set.of(BROKER, SUPERVISOR),
              Guard.NONE,
              ReservationEffect.NONE),
          t(
              CANCEL_REQUESTED,
              CANCELLED,
              Set.of(EXECUTOR, RECONCILER, BROKER),
              Guard.NO_EFFECT_ESTABLISHED,
              ReservationEffect.RELEASE),
          t(
              CANCEL_REQUESTED,
              SUCCEEDED,
              Set.of(EXECUTOR, RECONCILER),
              Guard.NONE,
              ReservationEffect.SETTLE),
          t(
              CANCEL_REQUESTED,
              FAILED_NO_EFFECT,
              Set.of(EXECUTOR, RECONCILER),
              Guard.NO_EFFECT_ESTABLISHED,
              ReservationEffect.RELEASE),
          t(
              CANCEL_REQUESTED,
              UNKNOWN,
              Set.of(EXECUTOR, RECONCILER),
              Guard.NONE,
              ReservationEffect.HOLD_UNKNOWN),
          t(
              UNKNOWN,
              RECONCILED,
              Set.of(RECONCILER),
              Guard.AUTHORITATIVE_EVIDENCE,
              ReservationEffect.RESOLVE));

  private ActionStateMachine() {}

  private static Transition t(
      ActionState from,
      ActionState to,
      Set<ActionActor> actors,
      Guard guard,
      ReservationEffect effect) {
    return new Transition(from, to, actors, guard, effect);
  }

  public static Optional<Transition> find(ActionState from, ActionState to) {
    return TRANSITIONS.stream().filter(t -> t.from() == from && t.to() == to).findFirst();
  }

  public static boolean isTerminal(ActionState state) {
    return TERMINAL.contains(state);
  }

  public static Set<ActionState> successors(ActionState from) {
    Set<ActionState> result = EnumSet.noneOf(ActionState.class);
    TRANSITIONS.stream().filter(t -> t.from() == from).forEach(t -> result.add(t.to()));
    return result;
  }

  /**
   * Validates a transition request; returns the matching transition or throws. The persisted state
   * must be changed only after this succeeds, inside the same database transaction.
   */
  public static Transition require(
      ActionState from, ActionState to, ActionActor actor, TransitionContext context) {
    Transition transition =
        find(from, to)
            .orElseThrow(
                () ->
                    new IllegalTransitionException(
                        "ACTION_TRANSITION_NOT_ALLOWED", from + " -> " + to + " is not defined"));
    if (!transition.actors().contains(actor)) {
      throw new IllegalTransitionException(
          "ACTION_TRANSITION_ACTOR_NOT_ALLOWED", actor + " may not perform " + from + " -> " + to);
    }
    if (!transition.guard().holds(context)) {
      throw new IllegalTransitionException(
          "ACTION_TRANSITION_GUARD_FAILED", transition.guard().description());
    }
    return transition;
  }
}
