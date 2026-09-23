package dev.fuzegate.domain.action;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.ReleaseStatus;
import java.util.EnumSet;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Invariants of the persisted action state machine (ADR-0003, docs/state-machine.md), including
 * exhaustive invalid-transition checks. INV-08 (ordering), FS-08 (UNKNOWN), AT-RECON-03 (release
 * separation, contract part).
 */
@Tag("AT-INTENT-01")
@Tag("AT-RECON-01")
@Tag("AT-RECON-03")
class ActionStateMachineTest {

  private static final Set<ActionState> AFTER_INTENT =
      EnumSet.of(
          ActionState.INTENT_COMMITTED,
          ActionState.DISPATCHING,
          ActionState.UNKNOWN,
          ActionState.CANCEL_REQUESTED);

  @Test
  void terminalStatesHaveNoSuccessorsAndOthersDo() {
    for (ActionState state : ActionState.values()) {
      if (ActionStateMachine.isTerminal(state)) {
        assertThat(ActionStateMachine.successors(state)).as(state.name()).isEmpty();
      } else {
        assertThat(ActionStateMachine.successors(state)).as(state.name()).isNotEmpty();
      }
    }
  }

  @Test
  void unknownLeavesOnlyThroughReconciliationWithEvidence() {
    assertThat(ActionStateMachine.successors(ActionState.UNKNOWN))
        .containsExactly(ActionState.RECONCILED);
    Transition reconcile =
        ActionStateMachine.find(ActionState.UNKNOWN, ActionState.RECONCILED).orElseThrow();
    assertThat(reconcile.actors()).containsExactly(ActionActor.RECONCILER);
    assertThat(reconcile.guard()).isEqualTo(Guard.AUTHORITATIVE_EVIDENCE);
    assertThatThrownBy(
            () ->
                ActionStateMachine.require(
                    ActionState.UNKNOWN,
                    ActionState.RECONCILED,
                    ActionActor.RECONCILER,
                    TransitionContext.NONE))
        .isInstanceOf(IllegalTransitionException.class);
    for (ActionState target :
        EnumSet.of(ActionState.FAILED_NO_EFFECT, ActionState.CANCELLED, ActionState.DENIED)) {
      assertThat(ActionStateMachine.find(ActionState.UNKNOWN, target)).as(target.name()).isEmpty();
    }
  }

  @Test
  void expiryCanNeverActOnceIntentIsCommitted() {
    for (Transition t : ActionStateMachine.TRANSITIONS) {
      if (t.actors().contains(ActionActor.EXPIRY_TIMER)) {
        assertThat(AFTER_INTENT).as(t.from() + " -> " + t.to()).doesNotContain(t.from());
        assertThat(t.to()).isIn(ActionState.DENIED, ActionState.CANCELLED);
      }
    }
  }

  @Test
  void dispatchRequiresCommittedIntentAPermittingGuardAndAFencedClaim() {
    for (Transition t : ActionStateMachine.TRANSITIONS) {
      if (t.to() == ActionState.DISPATCHING) {
        assertThat(t.from()).isEqualTo(ActionState.INTENT_COMMITTED);
        assertThat(t.actors()).containsExactly(ActionActor.EXECUTOR);
      }
    }
    TransitionContext notPermitted = new TransitionContext(false, true, false, false);
    TransitionContext unfenced = new TransitionContext(true, false, false, false);
    for (TransitionContext context :
        new TransitionContext[] {TransitionContext.NONE, notPermitted, unfenced}) {
      assertThatThrownBy(
              () ->
                  ActionStateMachine.require(
                      ActionState.INTENT_COMMITTED,
                      ActionState.DISPATCHING,
                      ActionActor.EXECUTOR,
                      context))
          .isInstanceOf(IllegalTransitionException.class)
          .extracting(e -> ((IllegalTransitionException) e).reasonCode())
          .isEqualTo("ACTION_TRANSITION_GUARD_FAILED");
    }
  }

  @Test
  void effectsAreOnlyRecordedAfterDispatch() {
    for (Transition t : ActionStateMachine.TRANSITIONS) {
      if (t.to() == ActionState.SUCCEEDED
          || t.to() == ActionState.UNKNOWN
          || t.to() == ActionState.FAILED_NO_EFFECT) {
        assertThat(t.from()).isIn(ActionState.DISPATCHING, ActionState.CANCEL_REQUESTED);
      }
    }
  }

  @Test
  void knownNoEffectTransitionsRequireEstablishedNoEffect() {
    for (Transition t : ActionStateMachine.TRANSITIONS) {
      boolean afterDispatch =
          t.from() == ActionState.DISPATCHING || t.from() == ActionState.CANCEL_REQUESTED;
      if (afterDispatch
          && (t.to() == ActionState.FAILED_NO_EFFECT || t.to() == ActionState.CANCELLED)) {
        assertThat(t.guard()).as(t.from() + " -> " + t.to()).isEqualTo(Guard.NO_EFFECT_ESTABLISHED);
      }
    }
  }

  @Test
  void reservationsAreNeverReleasedWhileAnEffectIsPossible() {
    for (Transition t : ActionStateMachine.TRANSITIONS) {
      if (t.reservation() == ReservationEffect.RELEASE && AFTER_INTENT.contains(t.from())) {
        assertThat(t.guard()).as(t.from() + " -> " + t.to()).isEqualTo(Guard.NO_EFFECT_ESTABLISHED);
      }
      if (t.to() == ActionState.UNKNOWN) {
        assertThat(t.reservation()).isEqualTo(ReservationEffect.HOLD_UNKNOWN);
      }
    }
  }

  @Test
  void everyUndefinedOrWrongActorTransitionIsRejected() {
    TransitionContext all = new TransitionContext(true, true, true, true);
    int rejected = 0;
    for (ActionState from : ActionState.values()) {
      for (ActionState to : ActionState.values()) {
        for (ActionActor actor : ActionActor.values()) {
          boolean allowed =
              ActionStateMachine.find(from, to).map(t -> t.actors().contains(actor)).orElse(false);
          if (allowed) {
            assertThat(ActionStateMachine.require(from, to, actor, all).to()).isEqualTo(to);
          } else {
            assertThatThrownBy(() -> ActionStateMachine.require(from, to, actor, all))
                .isInstanceOf(IllegalTransitionException.class);
            rejected++;
          }
        }
      }
    }
    assertThat(rejected).isGreaterThan(1000);
  }

  @Test
  void responseReleaseIsIndependentOfTheExecutionOutcome() {
    assertThat(ReleaseRules.initialFor(ActionState.SUCCEEDED)).isEqualTo(ReleaseStatus.PENDING);
    assertThat(ReleaseRules.initialFor(ActionState.DENIED)).isEqualTo(ReleaseStatus.NOT_APPLICABLE);
    assertThat(
            ReleaseRules.allowed(
                ReleaseStatus.PENDING, ReleaseStatus.WITHHELD, ActionState.SUCCEEDED))
        .isTrue();
    assertThat(
            ReleaseRules.allowed(
                ReleaseStatus.WITHHELD, ReleaseStatus.RELEASED, ActionState.SUCCEEDED))
        .isTrue();
    assertThat(
            ReleaseRules.allowed(
                ReleaseStatus.PENDING, ReleaseStatus.RELEASED, ActionState.UNKNOWN))
        .isFalse();
    assertThat(
            ReleaseRules.allowed(
                ReleaseStatus.RELEASED, ReleaseStatus.WITHHELD, ActionState.SUCCEEDED))
        .isFalse();
    // Withholding a response never touches the execution state machine: SUCCEEDED stays terminal.
    assertThat(ActionStateMachine.successors(ActionState.SUCCEEDED)).isEmpty();
  }
}
