package dev.fuzegate.contracts.schema;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Function;

/**
 * Typed read access to an object that has already passed {@link SchemaValidator}. Accessors cast
 * without re-checking; never use this on unvalidated input.
 */
public final class Fields {

  private final JsonObject object;
  private final String path;

  public Fields(JsonObject object, String path) {
    this.object = object;
    this.path = path;
  }

  public String path(String name) {
    return path + "/" + name;
  }

  private JsonValue required(String name) {
    return object.get(name).orElseThrow(() -> new IllegalStateException("unvalidated: " + name));
  }

  public boolean has(String name) {
    return object.members().containsKey(name);
  }

  public String string(String name) {
    return ((JsonString) required(name)).value();
  }

  public Optional<String> optString(String name) {
    return object.get(name).map(v -> ((JsonString) v).value());
  }

  public long integer(String name) {
    return ((JsonInteger) required(name)).value();
  }

  public Optional<Long> optInteger(String name) {
    return object.get(name).map(v -> ((JsonInteger) v).value());
  }

  public boolean bool(String name) {
    return ((JsonBoolean) required(name)).value();
  }

  public Instant timestamp(String name) {
    return Timestamps.parse(string(name), path(name));
  }

  public Optional<Instant> optTimestamp(String name) {
    return optString(name).map(v -> Timestamps.parse(v, path(name)));
  }

  public <E extends Enum<E> & WireEnum> E enumValue(String name, Class<E> type) {
    return WireEnum.parse(type, string(name));
  }

  public <E extends Enum<E> & WireEnum> Optional<E> optEnum(String name, Class<E> type) {
    return optString(name).map(v -> WireEnum.parse(type, v));
  }

  public <E extends Enum<E> & WireEnum> List<E> enums(String name, Class<E> type) {
    return strings(name).stream().map(v -> WireEnum.parse(type, v)).toList();
  }

  public List<String> strings(String name) {
    return array(name).stream().map(v -> ((JsonString) v).value()).toList();
  }

  public List<JsonValue> array(String name) {
    return ((JsonArray) required(name)).items();
  }

  public <T> List<T> objects(String name, Function<Fields, T> decoder) {
    List<JsonValue> items = array(name);
    return java.util.stream.IntStream.range(0, items.size())
        .mapToObj(i -> decoder.apply(new Fields((JsonObject) items.get(i), path(name) + "/" + i)))
        .toList();
  }

  public <T> T object(String name, Function<Fields, T> decoder) {
    return decoder.apply(new Fields((JsonObject) required(name), path(name)));
  }

  public <T> Optional<T> optObject(String name, Function<Fields, T> decoder) {
    return object.get(name).map(v -> decoder.apply(new Fields((JsonObject) v, path(name))));
  }

  public Map<String, String> stringMap(String name) {
    Map<String, String> result = new TreeMap<>();
    ((JsonObject) required(name))
        .members()
        .forEach((key, value) -> result.put(key, ((JsonString) value).value()));
    return result;
  }
}
