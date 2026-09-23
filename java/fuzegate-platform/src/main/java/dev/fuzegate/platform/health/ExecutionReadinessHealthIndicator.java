package dev.fuzegate.platform.health;

import dev.fuzegate.platform.dispatch.DependencyState;
import dev.fuzegate.platform.dispatch.SecurityDependency;
import dev.fuzegate.platform.dispatch.SecurityDependencyRegistry;
import dev.fuzegate.platform.dispatch.SensitiveDispatchGuard;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.boot.health.contributor.Status;

/**
 * Execution readiness: whether this service could perform sensitive execution. Distinct from
 * liveness (process up) and readiness (can serve its current, non-sensitive role). Reports
 * OUT_OF_SERVICE unless every security dependency is READY.
 */
public final class ExecutionReadinessHealthIndicator implements HealthIndicator {

  private final SecurityDependencyRegistry registry;
  private final SensitiveDispatchGuard guard;

  public ExecutionReadinessHealthIndicator(
      SecurityDependencyRegistry registry, SensitiveDispatchGuard guard) {
    this.registry = registry;
    this.guard = guard;
  }

  @Override
  public Health health() {
    Map<SecurityDependency, DependencyState> snapshot = registry.snapshot();
    boolean ready = snapshot.values().stream().allMatch(DependencyState.READY::equals);
    Map<String, String> details = new LinkedHashMap<>();
    snapshot.forEach((dependency, state) -> details.put(dependency.name(), state.name()));
    Health.Builder builder = ready ? Health.up() : Health.status(Status.OUT_OF_SERVICE);
    return builder
        .withDetail("sensitiveDispatchPermitted", guard.sensitiveDispatchPermitted())
        .withDetail("dependencies", details)
        .build();
  }
}
