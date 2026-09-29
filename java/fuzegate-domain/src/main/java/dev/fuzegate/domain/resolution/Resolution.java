package dev.fuzegate.domain.resolution;

/**
 * Result of one resolution step: a trusted value, or a stable rejection.
 *
 * @param <T> resolved value type
 */
public sealed interface Resolution<T> {

  /**
   * Resolved.
   *
   * @param value trusted value
   * @param <T> value type
   */
  record Resolved<T>(T value) implements Resolution<T> {}

  /**
   * Rejected; fail closed.
   *
   * @param reason stable reason code
   * @param <T> value type
   */
  record Rejected<T>(ResolutionRejection reason) implements Resolution<T> {}

  static <T> Resolution<T> resolved(T value) {
    return new Resolved<>(value);
  }

  static <T> Resolution<T> rejected(ResolutionRejection reason) {
    return new Rejected<>(reason);
  }
}
