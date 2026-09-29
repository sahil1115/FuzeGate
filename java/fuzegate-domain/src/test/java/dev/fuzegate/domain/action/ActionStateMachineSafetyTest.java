package dev.fuzegate.domain.action;

import static dev.fuzegate.contracts.model.ActionState.CANCELLED;
import static dev.fuzegate.contracts.model.ActionState.CANCEL_REQUESTED;
import static dev.fuzegate.contracts.model.ActionState.DENIED;
import static dev.fuzegate.contracts.model.ActionState.DISPATCHING;
import static dev.fuzegate.contracts.model.ActionState.FAILED_NO_EFFECT;
import static dev.fuzegate.contracts.model.ActionState.INTENT_COMMITTED;
import static dev.fuzegate.contracts.model.ActionState.PROPOSED;
import static dev.fuzegate.contracts.model.ActionState.RECONCILED;
import static dev.fuzegate.contracts.model.ActionState.SUCCEEDED;
import static dev.fuzegate.contracts.model.ActionState.UNKNOWN;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.model.ActionState;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint A1: safety invariants of the action state machine, stated independently from ADR-0003
 * and the source plan (§6, §13, §14) and checked against every defined transition and every (from,
 * to, actor, guard-context) combination.
 */
@Tag("AT-INTENT-01")
@Tag("AT-RECON-01")
class ActionStateMachineSafetyTest {

  private static final Set<ActionState> FINAL_BY_ADR =
      EnumSet.of(DENIED, CANCELLED, SUCCEEDED, FAILED_NO_EFFECT, RECONCILED);

  private static List<TransitionContext> everyContext() {
    List<TransitionContext> contexts = new java.util.ArrayList<>();
    for (int bits = 0; bits < 16; bits++) {
      contexts.add(
          new TransitionContext(
              (bits & 1) != 0, (bits & 2) != 0, (bits & 4) != 0, (bits & 8) != 0));
    }
    return contexts;
  }

  private static boolean permitted(
      ActionState from, ActionState to, ActionActor actor, TransitionContext context) {
    try {
      ActionStateMachine.require(from, to, actor, context);
      return true;
    } catch (IllegalTransitionException e) {
      return false;
    }
  }

  @Test
  void nothingReEntersProposedAndFinalStatesHaveNoExit() {
    for (Transition t : ActionStateMachine.TRANSITIONS) {
      assertThat(t.to()).as(t.toString()).isNotEqualTo(PROPOSED);
      assertThat(FINAL_BY_ADR).as(t.toString()).doesNotContain(t.from());
    }
    assertThat(ActionStateMachine.TERMINAL).isEqualTo(FINAL_BY_ADR);
  }

  @Test
  void dispatchNeedsTheExecutorADispatchPermitAndAFencedClaimAllTogether() {
    for (ActionState from : ActionState.values()) {
      for (ActionActor actor : ActionActor.values()) {
        for (TransitionContext c : everyContext()) {
          boolean expected =
              from == INTENT_COMMITTED
                  && actor == ActionActor.EXECUTOR
                  && c.sensitiveDispatchPermitted()
                  && c.fencedClaimHeld();
          assertThat(permitted(from, DISPATCHING, actor, c))
              .as(from + " " + actor + " " + c)
              .isEqualTo(expected);
        }
      }
    }
  }

  @Test
  void effectOutcomesAreOnlyRecordedAfterAClaimedDispatch() {
    Set<ActionState> afterClaim = EnumSet.of(DISPATCHING, CANCEL_REQUESTED);
    for (Transition t : ActionStateMachine.TRANSITIONS) {
      if (t.to() == SUCCEEDED || t.to() == UNKNOWN || t.to() == CANCEL_REQUESTED) {
        assertThat(afterClaim).as(t.toString()).contains(t.from());
      }
    }
  }

  @Test
  void unknownLeavesOnlyThroughAuthoritativeReconciliationNeverByExpiry() {
    for (ActionState to : ActionState.values()) {
      for (ActionActor actor : ActionActor.values()) {
        for (TransitionContext c : everyContext()) {
          boolean expected =
              to == RECONCILED
                  && actor == ActionActor.RECONCILER
                  && c.authoritativeReconciliationEvidence();
          assertThat(permitted(UNKNOWN, to, actor, c))
              .as(to + " " + actor + " " + c)
              .isEqualTo(expected);
        }
      }
    }
    for (Transition t : ActionStateMachine.TRANSITIONS) {
      if (t.to() == UNKNOWN) {
        assertThat(t.reservation()).as(t.toString()).isEqualTo(ReservationEffect.HOLD_UNKNOWN);
      }
    }
  }

  @Test
  void theExpiryTimerCanNeverDeclareAnOutcome() {
    Set<ActionState> outcomes = EnumSet.of(SUCCEEDED, FAILED_NO_EFFECT, UNKNOWN, RECONCILED);
    for (Transition t : ActionStateMachine.TRANSITIONS) {
      if (t.actors().contains(ActionActor.EXPIRY_TIMER)) {
        assertThat(outcomes).as(t.toString()).doesNotContain(t.to());
        assertThat(t.from()).as(t.toString()).isNotIn(DISPATCHING, CANCEL_REQUESTED, UNKNOWN);
      }
    }
  }

  @Test
  void noEffectOutcomesAfterIntentRequireEstablishedNoEffect() {
    for (Transition t : ActionStateMachine.TRANSITIONS) {
      boolean afterIntent =
          EnumSet.of(INTENT_COMMITTED, DISPATCHING, CANCEL_REQUESTED).contains(t.from());
      if (afterIntent && (t.to() == FAILED_NO_EFFECT || t.to() == CANCELLED)) {
        assertThat(t.guard()).as(t.toString()).isEqualTo(Guard.NO_EFFECT_ESTABLISHED);
        for (ActionActor actor : t.actors()) {
          assertThatThrownBy(
                  () ->
                      ActionStateMachine.require(
                          t.from(), t.to(), actor, new TransitionContext(true, true, false, true)))
              .isInstanceOf(IllegalTransitionException.class);
        }
      }
    }
  }
}
