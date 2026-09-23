package dev.fuzegate.domain.action;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.ActionState;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import org.junit.jupiter.api.Tag;

/**
 * Random walks over the state machine with random actors and random guard facts. With sensitive
 * dispatch not permitted (the Phase 2 reality), no walk can ever reach DISPATCHING or any effect
 * state; and whenever dispatch is permitted, RECONCILED is only ever reached through UNKNOWN.
 */
@Tag("AT-INTENT-01")
class ActionStateMachinePropertiesTest {

  private static final List<ActionState> STATES = List.of(ActionState.values());
  private static final List<ActionActor> ACTORS = List.of(ActionActor.values());

  private static List<ActionState> walk(Random random, boolean dispatchPermitted) {
    List<ActionState> path = new ArrayList<>(List.of(ActionState.PROPOSED));
    ActionState current = ActionState.PROPOSED;
    for (int step = 0; step < 40 && !ActionStateMachine.isTerminal(current); step++) {
      ActionState to = STATES.get(random.nextInt(STATES.size()));
      ActionActor actor = ACTORS.get(random.nextInt(ACTORS.size()));
      TransitionContext context =
          new TransitionContext(
              dispatchPermitted, random.nextBoolean(), random.nextBoolean(), random.nextBoolean());
      try {
        ActionStateMachine.require(current, to, actor, context);
        current = to;
        path.add(current);
      } catch (IllegalTransitionException rejected) {
        // Invalid requests leave the state unchanged.
      }
    }
    return path;
  }

  @Property(tries = 2000)
  void withoutDispatchPermissionNoEffectStateIsReachable(@ForAll Random random) {
    List<ActionState> path = walk(random, false);
    assertThat(path)
        .doesNotContain(
            ActionState.DISPATCHING,
            ActionState.SUCCEEDED,
            ActionState.FAILED_NO_EFFECT,
            ActionState.UNKNOWN,
            ActionState.RECONCILED);
  }

  @Property(tries = 2000)
  void reconciledIsOnlyReachedThroughUnknown(@ForAll Random random) {
    List<ActionState> path = walk(random, true);
    int reconciled = path.indexOf(ActionState.RECONCILED);
    if (reconciled >= 0) {
      assertThat(path.get(reconciled - 1)).isEqualTo(ActionState.UNKNOWN);
    }
    int dispatching = path.indexOf(ActionState.DISPATCHING);
    if (dispatching >= 0) {
      assertThat(path.subList(0, dispatching))
          .contains(ActionState.RESERVED, ActionState.INTENT_COMMITTED);
    }
  }
}
