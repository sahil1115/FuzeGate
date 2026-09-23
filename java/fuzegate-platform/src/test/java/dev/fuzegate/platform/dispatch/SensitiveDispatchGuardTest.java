package dev.fuzegate.platform.dispatch;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.platform.config.DeploymentEnvironment;
import dev.fuzegate.platform.config.FuzegateProperties;
import dev.fuzegate.platform.config.InvalidConfigurationException;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** INV-04 / AT-FC-03: sensitive dispatch stays off until every security dependency is READY. */
@Tag("AT-FC-03")
class SensitiveDispatchGuardTest {

  private static FuzegateProperties properties(boolean sensitiveEnabled) {
    return new FuzegateProperties(
        DeploymentEnvironment.DEV,
        new FuzegateProperties.Dispatch(sensitiveEnabled),
        new FuzegateProperties.Dev(false));
  }

  private static SecurityDependencyProbe probe(
      SecurityDependency dependency, AtomicReference<DependencyState> state) {
    return new SecurityDependencyProbe() {
      @Override
      public SecurityDependency dependency() {
        return dependency;
      }

      @Override
      public DependencyState currentState() {
        return state.get();
      }
    };
  }

  private static List<SecurityDependencyProbe> allReady(AtomicReference<DependencyState> state) {
    return Arrays.stream(SecurityDependency.values()).map(d -> probe(d, state)).toList();
  }

  @Test
  void phaseOneHasNoProbesSoNothingIsExecutionReady() {
    SecurityDependencyRegistry registry = new SecurityDependencyRegistry(List.of());
    assertThat(registry.executionReady()).isFalse();
    assertThat(registry.snapshot())
        .allSatisfy((d, s) -> assertThat(s).isEqualTo(DependencyState.NOT_IMPLEMENTED));
  }

  @Test
  void disabledByDefaultStartsButNeverPermitsDispatch() {
    SensitiveDispatchGuard guard =
        new SensitiveDispatchGuard(properties(false), new SecurityDependencyRegistry(List.of()));
    assertThat(guard.sensitiveDispatchRequested()).isFalse();
    assertThat(guard.sensitiveDispatchPermitted()).isFalse();
  }

  @Test
  void enablingWithMissingDependenciesRefusesStartup() {
    assertThatThrownBy(
            () ->
                new SensitiveDispatchGuard(
                    properties(true), new SecurityDependencyRegistry(List.of())))
        .isInstanceOf(InvalidConfigurationException.class)
        .hasMessageContaining("FG-CFG-DISPATCH")
        .hasMessageContaining("KILL_STATE");
  }

  @Test
  void enablingWithOneUnavailableDependencyRefusesStartup() {
    AtomicReference<DependencyState> ready = new AtomicReference<>(DependencyState.READY);
    AtomicReference<DependencyState> down = new AtomicReference<>(DependencyState.UNAVAILABLE);
    List<SecurityDependencyProbe> probes =
        Arrays.stream(SecurityDependency.values())
            .map(d -> probe(d, d == SecurityDependency.DURABLE_INTENT ? down : ready))
            .toList();
    assertThatThrownBy(
            () ->
                new SensitiveDispatchGuard(
                    properties(true), new SecurityDependencyRegistry(probes)))
        .hasMessageContaining("DURABLE_INTENT");
  }

  @Test
  void permissionIsReevaluatedAndClosesWhenADependencyDegrades() {
    AtomicReference<DependencyState> state = new AtomicReference<>(DependencyState.READY);
    SensitiveDispatchGuard guard =
        new SensitiveDispatchGuard(
            properties(true), new SecurityDependencyRegistry(allReady(state)));
    assertThat(guard.sensitiveDispatchPermitted()).isTrue();
    state.set(DependencyState.UNAVAILABLE);
    assertThat(guard.sensitiveDispatchPermitted()).isFalse();
  }

  @Test
  void failingOrNullProbesFailClosed() {
    SecurityDependencyProbe throwing =
        new SecurityDependencyProbe() {
          @Override
          public SecurityDependency dependency() {
            return SecurityDependency.KILL_STATE;
          }

          @Override
          public DependencyState currentState() {
            throw new IllegalStateException("lease store unreachable");
          }
        };
    SecurityDependencyProbe nullState =
        probe(SecurityDependency.POLICY_EVALUATOR, new AtomicReference<>(null));
    SecurityDependencyRegistry registry =
        new SecurityDependencyRegistry(List.of(throwing, nullState));
    assertThat(registry.snapshot())
        .containsEntry(SecurityDependency.KILL_STATE, DependencyState.UNAVAILABLE)
        .containsEntry(SecurityDependency.POLICY_EVALUATOR, DependencyState.UNAVAILABLE);
    assertThat(registry.executionReady()).isFalse();
  }

  @Test
  void duplicateProbesForOneDependencyAreRejected() {
    AtomicReference<DependencyState> state = new AtomicReference<>(DependencyState.READY);
    assertThatThrownBy(
            () ->
                new SecurityDependencyRegistry(
                    List.of(
                        probe(SecurityDependency.APPROVALS, state),
                        probe(SecurityDependency.APPROVALS, state))))
        .isInstanceOf(IllegalStateException.class);
  }
}
