package dev.fuzegate.verifier;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strict access to one JSON object of an export or an input file. Every document is parsed with
 * duplicate-key, depth and size limits, must name only the members its format allows, and must be
 * in RFC 8785 canonical form when it is signed or hashed. Anything else is {@link Malformed}.
 */
final class Doc {

  static final Pattern IDENTIFIER =
      Pattern.compile("^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$");
  static final Pattern DIGEST = Pattern.compile("^sha256:[0-9a-f]{64}$");

  /** An input that does not have the strict form its format requires. */
  static final class Malformed extends RuntimeException {
    private static final long serialVersionUID = 1L;

    Malformed(String message) {
      super(message);
    }
  }

  private final JsonObject object;
  private final String where;

  private Doc(JsonObject object, String where) {
    this.object = object;
    this.where = where;
  }

  static Doc parse(byte[] bytes, ParseLimits limits, String where) {
    try {
      return new Doc(StrictJsonParser.parseObject(bytes, limits), where);
    } catch (RuntimeException e) {
      throw new Malformed(where + ": not strict JSON");
    }
  }

  /** Parses a document that must also be exactly its canonical encoding. */
  static Doc parseCanonical(byte[] bytes, ParseLimits limits, String where) {
    Doc doc = parse(bytes, limits, where);
    if (!Arrays.equals(CanonicalJson.bytes(doc.object), bytes)) {
      throw new Malformed(where + ": not canonical");
    }
    return doc;
  }

  static Doc of(JsonObject object, String where) {
    return new Doc(object, where);
  }

  JsonObject json() {
    return object;
  }

  String where() {
    return where;
  }

  /** Requires that every member is one of the allowed names (unknown members are refused). */
  Doc only(Set<String> allowed) {
    for (String name : object.members().keySet()) {
      if (!allowed.contains(name)) {
        throw new Malformed(where + ": unexpected member " + name);
      }
    }
    return this;
  }

  boolean has(String name) {
    return object.get(name).isPresent();
  }

  String str(String name) {
    return optStr(name).orElseThrow(() -> new Malformed(where + ": missing " + name));
  }

  Optional<String> optStr(String name) {
    Optional<JsonValue> v = object.get(name);
    if (v.isEmpty()) {
      return Optional.empty();
    }
    if (v.get() instanceof JsonString s) {
      return Optional.of(s.value());
    }
    throw new Malformed(where + ": " + name + " is not a string");
  }

  String id(String name) {
    String value = str(name);
    if (!IDENTIFIER.matcher(value).matches()) {
      throw new Malformed(where + ": " + name + " is not an identifier");
    }
    return value;
  }

  String digest(String name) {
    String value = str(name);
    if (!DIGEST.matcher(value).matches()) {
      throw new Malformed(where + ": " + name + " is not a digest");
    }
    return value;
  }

  String constant(String name, String expected) {
    String value = str(name);
    if (!value.equals(expected)) {
      throw new Malformed(where + ": " + name + " must be " + expected);
    }
    return value;
  }

  long lng(String name) {
    return optLng(name).orElseThrow(() -> new Malformed(where + ": missing " + name));
  }

  Optional<Long> optLng(String name) {
    Optional<JsonValue> v = object.get(name);
    if (v.isEmpty()) {
      return Optional.empty();
    }
    if (v.get() instanceof JsonInteger n) {
      return Optional.of(n.value());
    }
    throw new Malformed(where + ": " + name + " is not an integer");
  }

  Doc obj(String name) {
    Optional<JsonValue> v = object.get(name);
    if (v.isPresent() && v.get() instanceof JsonObject o) {
      return new Doc(o, where + "." + name);
    }
    throw new Malformed(where + ": " + name + " is not an object");
  }

  List<Doc> objects(String name) {
    List<Doc> out = new ArrayList<>();
    int i = 0;
    for (JsonValue item : array(name)) {
      if (!(item instanceof JsonObject o)) {
        throw new Malformed(where + ": " + name + " holds a non-object");
      }
      out.add(new Doc(o, where + "." + name + "[" + i++ + "]"));
    }
    return out;
  }

  List<String> strings(String name) {
    List<String> out = new ArrayList<>();
    for (JsonValue item : array(name)) {
      if (!(item instanceof JsonString s)) {
        throw new Malformed(where + ": " + name + " holds a non-string");
      }
      out.add(s.value());
    }
    return out;
  }

  List<JsonValue> array(String name) {
    Optional<JsonValue> v = object.get(name);
    if (v.isPresent() && v.get() instanceof JsonArray a) {
      return a.items();
    }
    throw new Malformed(where + ": " + name + " is not an array");
  }
}
