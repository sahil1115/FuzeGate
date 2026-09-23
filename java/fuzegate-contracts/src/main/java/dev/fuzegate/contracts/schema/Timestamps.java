package dev.fuzegate.contracts.schema;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;

/**
 * Wire form for instants: UTC with exactly millisecond precision, e.g. {@code
 * 2026-09-23T04:51:59.692Z}. Exactly one textual form exists per instant, so timestamps never
 * create digest ambiguity.
 */
public final class Timestamps {

  private static final DateTimeFormatter FORMAT =
      DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

  private static final Instant LATEST = Instant.parse("9999-12-31T23:59:59.999Z");

  private Timestamps() {}

  public static String format(Instant instant) {
    return FORMAT.format(instant);
  }

  /** Parses the exact wire form; anything else (offsets, other precisions) is rejected. */
  public static Instant parse(String value, String path) {
    if (!Types.TIMESTAMP.matcher(value).matches()) {
      throw new ContractViolation(ViolationCode.INVALID_VALUE, path, "timestamp format");
    }
    Instant instant;
    try {
      instant = Instant.parse(value);
    } catch (DateTimeParseException e) {
      throw new ContractViolation(ViolationCode.INVALID_VALUE, path, "timestamp not a valid date");
    }
    if (!format(instant).equals(value)) {
      throw new ContractViolation(ViolationCode.INVALID_VALUE, path, "timestamp not canonical");
    }
    return instant;
  }

  /** Rejects instants that are not exactly representable in the wire form. */
  public static Instant requireMillis(Instant instant, String field) {
    if (instant.getNano() % 1_000_000 != 0) {
      throw new ContractViolation(
          ViolationCode.CONSTRAINT_VIOLATION, field, "timestamps have millisecond precision");
    }
    if (instant.getEpochSecond() < 0 || instant.isAfter(LATEST)) {
      throw new ContractViolation(ViolationCode.CONSTRAINT_VIOLATION, field, "timestamp range");
    }
    return instant;
  }
}
