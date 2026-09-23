package dev.fuzegate.platform.dispatch;

/**
 * Current state of a security dependency. Only {@link #READY} counts towards execution readiness.
 */
public enum DependencyState {
  READY,
  UNAVAILABLE,
  NOT_IMPLEMENTED
}
