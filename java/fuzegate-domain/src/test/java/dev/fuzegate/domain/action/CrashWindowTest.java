package dev.fuzegate.domain.action;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.ActionState;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Crash windows and their recovery transitions are consistent with the state machine. AT-INTENT-03.
 */
@Tag("AT-INTENT-03")
class CrashWindowTest {

  private static final Set<ActionState> EFFECT_POSSIBLE =
      EnumSet.of(ActionState.DISPATCHING, ActionState.UNKNOWN, ActionState.CANCEL_REQUESTED);

  @Test
  void everyRecoveryIsAnAllowedTransitionForItsActor() {
    for (CrashWindow window : CrashWindow.values()) {
      for (CrashWindow.Recovery r : window.recoveries()) {
        Transition t =
            ActionStateMachine.find(window.state(), r.to())
                .orElseThrow(() -> new AssertionError(window + " -> " + r.to() + " undefined"));
        assertThat(t.actors()).as(window.name()).contains(r.actor());
      }
    }
  }

  @Test
  void noWindowWhereAnEffectIsPossibleRecoversToASafeFailureOrByExpiry() {
    for (CrashWindow window : CrashWindow.values()) {
      if (!EFFECT_POSSIBLE.contains(window.state())) {
        continue;
      }
      for (CrashWindow.Recovery r : window.recoveries()) {
        assertThat(r.actor()).as(window.name()).isNotEqualTo(ActionActor.EXPIRY_TIMER);
        Transition t = ActionStateMachine.find(window.state(), r.to()).orElseThrow();
        if (r.to() == ActionState.FAILED_NO_EFFECT || r.to() == ActionState.CANCELLED) {
          assertThat(t.guard()).as(window.name()).isEqualTo(Guard.NO_EFFECT_ESTABLISHED);
        }
      }
    }
    assertThat(CrashWindow.CW10_RECONCILIATION.recoveries())
        .extracting(CrashWindow.Recovery::to)
        .containsOnly(ActionState.RECONCILED);
  }

  @Test
  void everyNonTerminalStateHasADocumentedCrashWindow() {
    Set<ActionState> covered = EnumSet.noneOf(ActionState.class);
    Arrays.stream(CrashWindow.values()).forEach(w -> covered.add(w.state()));
    for (ActionState state : ActionState.values()) {
      if (!ActionStateMachine.isTerminal(state)) {
        assertThat(covered).as(state.name()).contains(state);
      }
    }
  }
}
