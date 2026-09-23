package dev.fuzegate.contracts.json;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * An immutable JSON object. Member order is preserved for readability only; canonical bytes always
 * sort members (RFC 8785), so order never affects digests.
 */
public record JsonObject(Map<String, JsonValue> members) implements JsonValue {

  public JsonObject {
    members = Collections.unmodifiableMap(new LinkedHashMap<>(members));
  }

  @Override
  public String typeName() {
    return "object";
  }

  public Optional<JsonValue> get(String name) {
    return Optional.ofNullable(members.get(name));
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builder that refuses duplicate member names and never stores null. */
  public static final class Builder {
    private final Map<String, JsonValue> members = new LinkedHashMap<>();

    private Builder() {}

    public Builder put(String name, JsonValue value) {
      Objects.requireNonNull(value, name);
      if (members.putIfAbsent(name, value) != null) {
        throw new IllegalStateException("duplicate member " + name);
      }
      return this;
    }

    public Builder put(String name, String value) {
      return put(name, new JsonString(value));
    }

    public Builder put(String name, long value) {
      return put(name, new JsonInteger(value));
    }

    public Builder put(String name, boolean value) {
      return put(name, JsonBoolean.of(value));
    }

    /** Adds the member only when present; absent optionals are omitted, never written as null. */
    public <T> Builder putIfPresent(
        String name, Optional<T> value, Function<T, JsonValue> encoder) {
      value.ifPresent(v -> put(name, encoder.apply(v)));
      return this;
    }

    public <T> Builder putArray(String name, List<T> values, Function<T, JsonValue> encoder) {
      return put(name, new JsonArray(values.stream().map(encoder).toList()));
    }

    public JsonObject build() {
      return new JsonObject(members);
    }
  }
}
