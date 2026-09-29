package dev.fuzegate.adapters.payments;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import java.util.ArrayList;
import java.util.List;

/**
 * Strict, typed reading of a provider answer. Any missing member, wrong type or oversized document
 * throws {@link IllegalArgumentException}; callers treat that as a malformed answer (fail closed).
 */
public final class Answer {

  public static final int MAX_BYTES = 16 * 1024;
  private static final ParseLimits LIMITS = new ParseLimits(MAX_BYTES, 4, 4_096, 1_001);

  private final JsonObject body;

  private Answer(JsonObject body) {
    this.body = body;
  }

  /** The bound of a ticket answer (the support.read output bound). */
  public static final int MAX_TICKET_BYTES = 32 * 1024;

  private static final ParseLimits TICKET_LIMITS =
      new ParseLimits(MAX_TICKET_BYTES, 4, MAX_TICKET_BYTES, 256);

  /** Parses a ticket answer (larger, with message text), with its own bound. */
  public static Answer parseTicket(byte[] bytes) {
    try {
      return new Answer(StrictJsonParser.parseObject(bytes, TICKET_LIMITS));
    } catch (RuntimeException e) {
      throw new IllegalArgumentException("malformed provider answer", e);
    }
  }

  public static Answer parse(byte[] bytes) {
    try {
      return new Answer(StrictJsonParser.parseObject(bytes, LIMITS));
    } catch (RuntimeException e) {
      throw new IllegalArgumentException("malformed provider answer", e);
    }
  }

  public String string(String name) {
    return value(name, JsonString.class).value();
  }

  public long integer(String name) {
    return value(name, JsonInteger.class).value();
  }

  public boolean bool(String name) {
    return value(name, JsonBoolean.class).value();
  }

  public Answer object(String name) {
    return new Answer(value(name, JsonObject.class));
  }

  public List<String> strings(String name) {
    List<String> out = new ArrayList<>();
    for (JsonValue item : value(name, JsonArray.class).items()) {
      if (!(item instanceof JsonString s)) {
        throw new IllegalArgumentException("expected strings in " + name);
      }
      out.add(s.value());
    }
    return out;
  }

  private <T extends JsonValue> T value(String name, Class<T> type) {
    JsonValue value =
        body.get(name).orElseThrow(() -> new IllegalArgumentException("missing " + name));
    if (!type.isInstance(value)) {
      throw new IllegalArgumentException("wrong type for " + name);
    }
    return type.cast(value);
  }
}
