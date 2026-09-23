package dev.fuzegate.contracts.json;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Canonical JSON bytes per RFC 8785 (JSON Canonicalization Scheme) for FuzeGate's integer-only
 * value tree.
 *
 * <ul>
 *   <li>No insignificant whitespace.
 *   <li>Object members sorted by member name compared as UTF-16 code units ({@link
 *       String#compareTo} is exactly this order).
 *   <li>Strings: only {@code "} and {@code \} and U+0000..U+001F are escaped; {@code \b \t \n \f
 *       \r} use short forms, other controls use a lowercase six-character escape (backslash, letter
 *       u, 00, two hex digits); all other characters, including non-ASCII, are emitted literally as
 *       UTF-8.
 *   <li>Integers in plain decimal (the ECMAScript form of I-JSON safe integers; {@code -0} is
 *       {@code 0}).
 * </ul>
 *
 * FuzeGate never applies Unicode normalization, case folding or trimming while canonicalizing:
 * distinct strings always produce distinct bytes.
 */
public final class CanonicalJson {

  private CanonicalJson() {}

  public static byte[] bytes(JsonValue value) {
    return string(value).getBytes(StandardCharsets.UTF_8);
  }

  public static String string(JsonValue value) {
    StringBuilder out = new StringBuilder();
    write(value, out);
    return out.toString();
  }

  private static void write(JsonValue value, StringBuilder out) {
    switch (value) {
      case JsonObject object -> {
        List<Map.Entry<String, JsonValue>> entries = new ArrayList<>(object.members().entrySet());
        entries.sort(Map.Entry.comparingByKey());
        out.append('{');
        for (int i = 0; i < entries.size(); i++) {
          if (i > 0) {
            out.append(',');
          }
          writeString(entries.get(i).getKey(), out);
          out.append(':');
          write(entries.get(i).getValue(), out);
        }
        out.append('}');
      }
      case JsonArray array -> {
        out.append('[');
        for (int i = 0; i < array.items().size(); i++) {
          if (i > 0) {
            out.append(',');
          }
          write(array.items().get(i), out);
        }
        out.append(']');
      }
      case JsonString string -> writeString(string.value(), out);
      case JsonInteger integer -> out.append(integer.value());
      case JsonBoolean bool -> out.append(bool.value() ? "true" : "false");
      case JsonNull ignored -> out.append("null");
    }
  }

  static void writeString(String value, StringBuilder out) {
    out.append('"');
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '"' -> out.append("\\\"");
        case '\\' -> out.append("\\\\");
        case '\b' -> out.append("\\b");
        case '\t' -> out.append("\\t");
        case '\n' -> out.append("\\n");
        case '\f' -> out.append("\\f");
        case '\r' -> out.append("\\r");
        default -> {
          if (c < 0x20) {
            out.append("\\u00");
            out.append(Character.forDigit(c >> 4, 16));
            out.append(Character.forDigit(c & 0xF, 16));
          } else {
            out.append(c);
          }
        }
      }
    }
    out.append('"');
  }
}
