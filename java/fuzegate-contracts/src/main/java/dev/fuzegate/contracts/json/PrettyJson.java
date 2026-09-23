package dev.fuzegate.contracts.json;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Deterministic human-readable JSON (2-space indent, members sorted like canonical form, LF line
 * endings, trailing newline). Used for exported schemas and fixtures; never used for digests.
 */
public final class PrettyJson {

  private PrettyJson() {}

  public static String string(JsonValue value) {
    StringBuilder out = new StringBuilder();
    write(value, out, 0);
    return out.append('\n').toString();
  }

  private static void write(JsonValue value, StringBuilder out, int indent) {
    switch (value) {
      case JsonObject object -> {
        if (object.members().isEmpty()) {
          out.append("{}");
          return;
        }
        List<Map.Entry<String, JsonValue>> entries = new ArrayList<>(object.members().entrySet());
        entries.sort(Map.Entry.comparingByKey());
        out.append("{\n");
        for (int i = 0; i < entries.size(); i++) {
          pad(out, indent + 1);
          CanonicalJson.writeString(entries.get(i).getKey(), out);
          out.append(": ");
          write(entries.get(i).getValue(), out, indent + 1);
          out.append(i + 1 < entries.size() ? ",\n" : "\n");
        }
        pad(out, indent);
        out.append('}');
      }
      case JsonArray array -> {
        if (array.items().isEmpty()) {
          out.append("[]");
          return;
        }
        out.append("[\n");
        for (int i = 0; i < array.items().size(); i++) {
          pad(out, indent + 1);
          write(array.items().get(i), out, indent + 1);
          out.append(i + 1 < array.items().size() ? ",\n" : "\n");
        }
        pad(out, indent);
        out.append(']');
      }
      default -> out.append(CanonicalJson.string(value));
    }
  }

  private static void pad(StringBuilder out, int indent) {
    out.append("  ".repeat(indent));
  }
}
