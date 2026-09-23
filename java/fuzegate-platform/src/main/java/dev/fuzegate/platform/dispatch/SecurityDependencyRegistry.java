package dev.fuzegate.platform.dispatch;

import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Aggregates security-dependency probes. Missing probes, probe failures and {@code null} states all
 * fail closed: the service is execution-ready only when every dependency reports READY.
 */
public final class SecurityDependencyRegistry {

  private final Map<SecurityDependency, SecurityDependencyProbe> probes;

  public SecurityDependencyRegistry(List<SecurityDependencyProbe> probes) {
    Map<SecurityDependency, SecurityDependencyProbe> byDependency =
        new EnumMap<>(SecurityDependency.class);
    for (SecurityDependencyProbe probe : probes) {
      SecurityDependencyProbe previous = byDependency.putIfAbsent(probe.dependency(), probe);
      if (previous != null) {
        throw new IllegalStateException(
            "More than one probe registered for security dependency " + probe.dependency());
      }
    }
    this.probes = Collections.unmodifiableMap(byDependency);
  }

  /** Returns the current state of every dependency, in declaration order. */
  public Map<SecurityDependency, DependencyState> snapshot() {
    Map<SecurityDependency, DependencyState> states = new EnumMap<>(SecurityDependency.class);
    for (SecurityDependency dependency : SecurityDependency.values()) {
      states.put(dependency, stateOf(dependency));
    }
    return Collections.unmodifiableMap(states);
  }

  /** Returns whether every security dependency is READY. */
  public boolean executionReady() {
    return snapshot().values().stream().allMatch(DependencyState.READY::equals);
  }

  // Any probe failure fails closed as UNAVAILABLE rather than propagating.
  private DependencyState stateOf(SecurityDependency dependency) {
    SecurityDependencyProbe probe = probes.get(dependency);
    if (probe == null) {
      return DependencyState.NOT_IMPLEMENTED;
    }
    try {
      DependencyState state = probe.currentState();
      return state == null ? DependencyState.UNAVAILABLE : state;
    } catch (RuntimeException e) {
      return DependencyState.UNAVAILABLE;
    }
  }
}
