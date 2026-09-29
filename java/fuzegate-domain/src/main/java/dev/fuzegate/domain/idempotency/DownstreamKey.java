package dev.fuzegate.domain.idempotency;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.regex.Pattern;

/**
 * The stable idempotency key FuzeGate sends to the provider for one action. It is generated once,
 * from 128 random bits, persisted in the idempotency record before any transport attempt, and never
 * regenerated: every attempt, retry and recovery of the action reuses it (ADR-0003, ADR-0010). It
 * reveals nothing about the caller's key, tenant or action.
 *
 * @param value {@code fgk-} followed by 32 lower-case hex digits
 */
public record DownstreamKey(String value) {

  public static final Pattern FORMAT = Pattern.compile("fgk-[0-9a-f]{32}");

  public DownstreamKey {
    if (value == null || !FORMAT.matcher(value).matches()) {
      throw new IllegalArgumentException("downstream key has an invalid form");
    }
  }

  /** A fresh key; only the idempotency store calls this, once per new action. */
  public static DownstreamKey generate(SecureRandom random) {
    byte[] bytes = new byte[16];
    random.nextBytes(bytes);
    return new DownstreamKey("fgk-" + HexFormat.of().formatHex(bytes));
  }

  @Override
  public String toString() {
    return value;
  }
}
