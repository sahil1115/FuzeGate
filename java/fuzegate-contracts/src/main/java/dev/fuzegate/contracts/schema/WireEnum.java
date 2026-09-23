package dev.fuzegate.contracts.schema;

/** An enum with a stable, exact-case wire value. */
public interface WireEnum {

  /** Wire value; defaults to the constant name (UPPER_SNAKE_CASE). */
  default String wire() {
    return ((Enum<?>) this).name();
  }

  /** Parses an exact wire value; returns null when unknown (callers validate first). */
  static <E extends Enum<E> & WireEnum> E parse(Class<E> type, String wire) {
    for (E constant : type.getEnumConstants()) {
      if (constant.wire().equals(wire)) {
        return constant;
      }
    }
    return null;
  }
}
