package dev.fuzegate.domain.action;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.domain.action.DispatchFaultPoint.Recovery;
import java.util.EnumSet;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The enumerated dispatch fault points are consistent with the state machine and never allow an
 * unsafe recovery (Phase 9): wherever a request may have left, nothing is released, resent or
 * reported as settled; wherever it cannot have left, the durable state is before the fence.
 */
@Tag("AT-INTENT-03")
@Tag("INV-08")
class DispatchFaultPointTest {

  private static final Set<ActionState> BEFORE_FENCE =
      EnumSet.of(ActionState.READY, ActionState.RESERVED, ActionState.INTENT_COMMITTED);

  private static final Set<Recovery> SAFE_WHEN_SENT =
      EnumSet.of(
          Recovery.MARK_UNKNOWN_AFTER_LEASE,
          Recovery.EXECUTOR_RECORDS_UNKNOWN,
          Recovery.NOTHING_TO_DO);

  @Test
  void everyFaultPointLiesInItsCrashWindow() {
    for (DispatchFaultPoint point : DispatchFaultPoint.values()) {
      assertThat(point.durableState()).as(point.name()).isEqualTo(point.window().state());
    }
  }

  @Test
  void aRequestMayHaveLeftExactlyFromTheFenceOn() {
    for (DispatchFaultPoint point : DispatchFaultPoint.values()) {
      assertThat(point.mayHaveSent())
          .as(point.name())
          .isEqualTo(!BEFORE_FENCE.contains(point.durableState()));
    }
  }

  @Test
  void whereARequestMayHaveLeftNothingIsReleasedOrResent() {
    for (DispatchFaultPoint point : DispatchFaultPoint.values()) {
      if (point.mayHaveSent()) {
        assertThat(point.recovery()).as(point.name()).isIn(SAFE_WHEN_SENT);
      }
    }
  }

  @Test
  void everyRecoveryIsAnAllowedTransitionFromTheDurableState() {
    for (DispatchFaultPoint point : DispatchFaultPoint.values()) {
      point
          .recovery()
          .next()
          .ifPresent(
              next ->
                  assertThat(ActionStateMachine.find(point.durableState(), next))
                      .as(point.name())
                      .isPresent());
    }
    Transition abandon =
        ActionStateMachine.find(ActionState.INTENT_COMMITTED, ActionState.CANCELLED).orElseThrow();
    assertThat(abandon.guard()).isEqualTo(Guard.NO_EFFECT_ESTABLISHED);
    assertThat(abandon.actors()).contains(ActionActor.BROKER);
    assertThat(
            ActionStateMachine.find(ActionState.DISPATCHING, ActionState.UNKNOWN)
                .orElseThrow()
                .actors())
        .contains(ActionActor.RECONCILER, ActionActor.EXECUTOR);
  }

  @Test
  void everyDurableCommitAndTransportBoundaryHasAFaultPoint() {
    Set<ActionState> states = EnumSet.noneOf(ActionState.class);
    for (DispatchFaultPoint point : DispatchFaultPoint.values()) {
      states.add(point.durableState());
    }
    assertThat(states)
        .containsExactlyInAnyOrder(
            ActionState.READY,
            ActionState.RESERVED,
            ActionState.INTENT_COMMITTED,
            ActionState.DISPATCHING,
            ActionState.SUCCEEDED,
            ActionState.UNKNOWN);
    assertThat(DispatchFaultPoint.values()).hasSize(15);
  }
}
