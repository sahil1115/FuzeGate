package dev.fuzegate.contracts;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.PrettyJson;
import dev.fuzegate.contracts.json.StrictJsonParser;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeMap;

/**
 * Golden digests of the shared fixtures ({@code contracts/fixtures/v1/digests.json}). Regenerate
 * only deliberately with {@code python scripts/dev.py export-contracts}; any other change is a
 * digest regression. The Python fixture check recomputes the same values independently.
 */
public final class GoldenDigests {

  public static final String WRITE_PROPERTY = "fuzegate.contracts.write";

  private GoldenDigests() {}

  public static boolean writeMode() {
    return Boolean.getBoolean(WRITE_PROPERTY);
  }

  public static Path file() {
    return FixturePaths.fixtures().resolve("digests.json");
  }

  public static Map<String, String> read() {
    Map<String, String> digests = new TreeMap<>();
    if (!Files.exists(file())) {
      return digests;
    }
    JsonObject root =
        StrictJsonParser.parseObject(FixturePaths.read(file()), ParseLimits.TRUSTED_RECORD);
    root.members().forEach((k, v) -> digests.put(k, ((JsonString) v).value()));
    return digests;
  }

  public static void write(Map<String, String> digests) {
    JsonObject.Builder builder = JsonObject.builder();
    new TreeMap<>(digests).forEach((k, v) -> builder.put(k, (JsonValue) new JsonString(v)));
    try {
      Files.writeString(file(), PrettyJson.string(builder.build()), StandardCharsets.UTF_8);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
