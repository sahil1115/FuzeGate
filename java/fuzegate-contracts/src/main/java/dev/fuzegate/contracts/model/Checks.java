package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import java.util.Objects;

/**
 * Constructor-time checks shared by contract records. All failures are {@link ContractViolation}s.
 */
public final class Checks {

  private Checks() {}

  public static <T> T present(T value, String field) {
    if (value == null) {
      throw new ContractViolation(ViolationCode.MISSING_FIELD, "/" + field, "required");
    }
    return value;
  }

  public static void rule(boolean condition, String field, String rule) {
    if (!condition) {
      throw new ContractViolation(ViolationCode.CONSTRAINT_VIOLATION, "/" + field, rule);
    }
  }

  public static long range(long value, long min, long max, String field) {
    if (value < min || value > max) {
      throw new ContractViolation(ViolationCode.NUMBER_OUT_OF_RANGE, "/" + field, "out of range");
    }
    return value;
  }

  public static void same(Object a, Object b, String field, String rule) {
    rule(Objects.equals(a, b), field, rule);
  }
}
