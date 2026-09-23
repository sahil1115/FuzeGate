package dev.fuzegate.platform.dispatch;

import dev.fuzegate.platform.config.ConfigurationViolation;
import dev.fuzegate.platform.config.FuzegateProperties;
import dev.fuzegate.platform.config.InvalidConfigurationException;
import java.util.List;
import java.util.Map;

/**
 * Startup and runtime guard that keeps sensitive dispatch off. Requesting sensitive dispatch while
 * any security dependency is not READY refuses startup; at runtime, dispatch is permitted only when
 * requested <em>and</em> every dependency is currently READY. No code path dispatches in Phase 1.
 */
public final class SensitiveDispatchGuard {

  private final boolean requested;
  private final SecurityDependencyRegistry registry;

  public SensitiveDispatchGuard(
      FuzegateProperties properties, SecurityDependencyRegistry registry) {
    this.requested = properties.dispatch().sensitiveEnabled();
    this.registry = registry;
    if (requested) {
      List<String> notReady =
          registry.snapshot().entrySet().stream()
              .filter(entry -> entry.getValue() != DependencyState.READY)
              .map(Map.Entry::getKey)
              .map(SecurityDependency::name)
              .toList();
      if (!notReady.isEmpty()) {
        throw new InvalidConfigurationException(
            List.of(
                new ConfigurationViolation(
                    "FG-CFG-DISPATCH",
                    "fuzegate.dispatch.sensitive-enabled=true refused; security dependencies not"
                        + " ready: "
                        + notReady)));
      }
    }
  }

  public boolean sensitiveDispatchRequested() {
    return requested;
  }

  /** Re-evaluated on every call: a dependency that stops being READY closes dispatch again. */
  public boolean sensitiveDispatchPermitted() {
    return requested && registry.executionReady();
  }
}
