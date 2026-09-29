package dev.fuzegate.contracts.export;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.FixturePaths;
import dev.fuzegate.contracts.GoldenDigests;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.PrettyJson;
import dev.fuzegate.contracts.json.StrictJsonParser;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * The machine-readable exports under contracts/ (JSON Schema 2020-12 and OpenAPI 3.1) are generated
 * from the same specs that validate input, and must match the committed files exactly. Regenerate
 * deliberately with {@code python scripts/dev.py export-contracts}.
 */
class ExportedArtifactsTest {

  private static final ParseLimits DOCUMENT = new ParseLimits(4_000_000, 32, 10_000, 1_000);

  private static Map<String, String> expected() {
    Map<String, String> files = new TreeMap<>();
    ContractCatalog.schemas()
        .forEach((name, doc) -> files.put("schemas/v1/" + name, PrettyJson.string(doc)));
    files.put(
        "openapi/fuzegate-broker.v1.openapi.json", PrettyJson.string(OpenApiDocument.build()));
    return files;
  }

  @Test
  void committedExportsMatchTheGeneratedContracts() throws IOException {
    Path root = FixturePaths.contractsRoot();
    Map<String, String> expected = expected();
    if (GoldenDigests.writeMode()) {
      for (Map.Entry<String, String> file : expected.entrySet()) {
        Path target = root.resolve(file.getKey());
        Files.createDirectories(target.getParent());
        Files.writeString(target, file.getValue(), StandardCharsets.UTF_8);
      }
    }
    List<String> drift = new ArrayList<>();
    for (Map.Entry<String, String> file : expected.entrySet()) {
      Path path = root.resolve(file.getKey());
      if (!Files.exists(path)
          || !Files.readString(path, StandardCharsets.UTF_8).equals(file.getValue())) {
        drift.add(file.getKey());
      }
    }
    try (Stream<Path> existing = Files.list(root.resolve("schemas/v1"))) {
      existing
          .map(p -> "schemas/v1/" + p.getFileName())
          .filter(p -> !expected.containsKey(p))
          .forEach(p -> drift.add(p + " (unexpected)"));
    }
    assertThat(drift).as("exports drifted; run python scripts/dev.py export-contracts").isEmpty();
  }

  @Test
  void exportsAreStrictJsonAndClosed() {
    for (Map.Entry<String, JsonObject> doc : ContractCatalog.schemas().entrySet()) {
      JsonObject parsed =
          StrictJsonParser.parseObject(
              PrettyJson.string(doc.getValue()).getBytes(StandardCharsets.UTF_8), DOCUMENT);
      assertThat(parsed.get("$schema"))
          .as(doc.getKey())
          .contains(new JsonString("https://json-schema.org/draft/2020-12/schema"));
      JsonObject defs = (JsonObject) parsed.get("$defs").orElseThrow();
      defs.members()
          .forEach(
              (name, def) ->
                  assertThat(((JsonObject) def).get("additionalProperties"))
                      .as(doc.getKey() + " " + name + " is closed")
                      .contains(JsonBoolean.FALSE));
    }
  }

  @Test
  void openApiIsAContractOnlyAndNeverExposesGrants() {
    JsonObject openApi = OpenApiDocument.build();
    assertThat(openApi.get("openapi")).contains(new JsonString("3.1.0"));
    assertThat(((JsonString) openApi.get("x-fuzegate-implementation-status").orElseThrow()).value())
        .startsWith("NOT_IMPLEMENTED");
    JsonObject schemas =
        (JsonObject)
            ((JsonObject) openApi.get("components").orElseThrow()).get("schemas").orElseThrow();
    JsonObject status =
        (JsonObject)
            ((JsonObject) schemas.get("ActionStatus").orElseThrow())
                .get("properties")
                .orElseThrow();
    // Phase 10: a RELEASED response carries only the bounded result (reference and amount).
    assertThat(status.members().keySet())
        .containsExactlyInAnyOrder(
            "schema_version", "action_id", "state", "release_status", "reason_code", "result");
    JsonObject result =
        (JsonObject)
            ((JsonObject) schemas.get("RefundResult").orElseThrow())
                .get("properties")
                .orElseThrow();
    assertThat(result.members().keySet()).containsExactlyInAnyOrder("refund_reference", "amount");
    assertThat(schemas.members().keySet())
        .doesNotContain("ApprovalGrant", "ApprovalEnvelope", "ExecutionEnvelope");
  }
}
