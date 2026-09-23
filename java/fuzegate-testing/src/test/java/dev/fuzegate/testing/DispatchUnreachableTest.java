package dev.fuzegate.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.domain.action.ActionActor;
import dev.fuzegate.domain.action.ActionStateMachine;
import dev.fuzegate.domain.action.IllegalTransitionException;
import dev.fuzegate.domain.action.TransitionContext;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import dev.fuzegate.platform.config.FuzegateProperties;
import dev.fuzegate.platform.dispatch.SecurityDependencyRegistry;
import dev.fuzegate.platform.dispatch.SensitiveDispatchGuard;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 2 acceptance: no state-changing adapter can yet be dispatched. The only way into
 * DISPATCHING requires the platform's SensitiveDispatchGuard to permit dispatch, and with no
 * security dependency implemented it never does (enabling it refuses startup).
 */
@Tag("AT-FC-03")
@Tag("AT-MED-01")
class DispatchUnreachableTest {

  @Test
  void theStateMachineCannotReachDispatchingWhileTheGuardDenies() {
    SensitiveDispatchGuard guard =
        new SensitiveDispatchGuard(
            new FuzegateProperties(
                DeploymentEnvironment.DEV,
                new FuzegateProperties.Dispatch(false),
                new FuzegateProperties.Dev(false)),
            new SecurityDependencyRegistry(List.of()));
    TransitionContext context =
        new TransitionContext(guard.sensitiveDispatchPermitted(), true, false, false);
    assertThat(guard.sensitiveDispatchPermitted()).isFalse();
    assertThatThrownBy(
            () ->
                ActionStateMachine.require(
                    ActionState.INTENT_COMMITTED,
                    ActionState.DISPATCHING,
                    ActionActor.EXECUTOR,
                    context))
        .isInstanceOf(IllegalTransitionException.class);
  }
}
