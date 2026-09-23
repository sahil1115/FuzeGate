package dev.fuzegate.platform.dispatch;

/**
 * Reports the live state of one security dependency. Implemented by the phase that builds the
 * dependency; a dependency without a probe is {@link DependencyState#NOT_IMPLEMENTED}.
 */
public interface SecurityDependencyProbe {

  SecurityDependency dependency();

  DependencyState currentState();
}
