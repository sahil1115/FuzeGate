package dev.fuzegate.contracts.schema;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Generates JSON Schema (draft 2020-12) from {@link TypeSpec}s. Properties JSON Schema cannot
 * express (duplicate-key rejection, NFC, forbidden characters, parse limits, canonical bytes) are
 * documented with {@code x-fuzegate-*} annotations and enforced only by the Java parser.
 */
public final class JsonSchemaExporter {

  public static final String DIALECT = "https://json-schema.org/draft/2020-12/schema";

  private final Map<String, ObjectSpec> definitions = new TreeMap<>();
  private final String refPrefix;

  private JsonSchemaExporter(String refPrefix) {
    this.refPrefix = refPrefix;
  }

  /**
   * Renders the given roots and every object type they reference as named definitions whose
   * references use {@code refPrefix} (e.g. {@code #/components/schemas/} for OpenAPI).
   */
  public static Map<String, JsonValue> definitions(List<ObjectSpec> roots, String refPrefix) {
    JsonSchemaExporter exporter = new JsonSchemaExporter(refPrefix);
    roots.forEach(exporter::reference);
    return exporter.renderAll();
  }

  /** A {@code $ref} object pointing at a named definition under {@code refPrefix}. */
  public static JsonObject ref(String refPrefix, ObjectSpec spec) {
    return JsonObject.builder().put("$ref", refPrefix + spec.name()).build();
  }

  private Map<String, JsonValue> renderAll() {
    Map<String, JsonValue> rendered = new TreeMap<>();
    while (rendered.size() < definitions.size()) {
      for (ObjectSpec spec : List.copyOf(definitions.values())) {
        rendered.computeIfAbsent(spec.name(), n -> objectSchema(spec));
      }
    }
    return rendered;
  }

  /** Schema document for one root object type. */
  public static JsonObject document(String id, ObjectSpec root, ParseLimits limits) {
    return documentOneOf(id, root.name(), root.description(), List.of(root), limits);
  }

  /**
   * Schema document whose root is exactly one of several object types (e.g. per-action variants).
   */
  public static JsonObject documentOneOf(
      String id, String title, String description, List<ObjectSpec> roots, ParseLimits limits) {
    JsonSchemaExporter exporter = new JsonSchemaExporter("#/$defs/");
    JsonObject.Builder document =
        JsonObject.builder()
            .put("$schema", DIALECT)
            .put("$id", id)
            .put("title", title)
            .put("description", description);
    if (roots.size() == 1) {
      document.put("$ref", exporter.reference(roots.get(0)));
    } else {
      document.putArray(
          "oneOf", roots, r -> JsonObject.builder().put("$ref", exporter.reference(r)).build());
    }
    JsonObject.Builder defs = JsonObject.builder();
    exporter.renderAll().forEach(defs::put);
    return document
        .put("$defs", defs.build())
        .put("x-fuzegate-parse-limits", limits(limits))
        .put(
            "x-fuzegate-parsing",
            "Strict UTF-8 without BOM; duplicate member names (after escape decoding) rejected;"
                + " null never accepted (optional members are omitted); integers only, within"
                + " +/-(2^53-1); no unpaired surrogates or noncharacters; no trailing content.")
        .put(
            "x-fuzegate-canonicalization",
            "Digests use RFC 8785 JSON Canonicalization Scheme bytes prefixed by a"
                + " domain-separation tag; see docs/contracts.md.")
        .build();
  }

  private static JsonObject limits(ParseLimits limits) {
    return JsonObject.builder()
        .put("max_bytes", limits.maxBytes())
        .put("max_depth", limits.maxDepth())
        .put("max_string_code_points", limits.maxStringCodePoints())
        .put("max_collection_size", limits.maxCollectionSize())
        .build();
  }

  private String reference(ObjectSpec spec) {
    ObjectSpec existing = definitions.putIfAbsent(spec.name(), spec);
    if (existing != null && !existing.equals(spec)) {
      throw new IllegalStateException("two different schemas named " + spec.name());
    }
    return refPrefix + spec.name();
  }

  private JsonValue schema(TypeSpec spec) {
    return switch (spec) {
      case StringSpec s -> stringSchema(s);
      case IntegerSpec i ->
          JsonObject.builder()
              .put("type", "integer")
              .put("minimum", i.minimum())
              .put("maximum", i.maximum())
              .put("description", i.description())
              .build();
      case BooleanSpec b ->
          JsonObject.builder().put("type", "boolean").put("description", b.description()).build();
      case ArraySpec a -> {
        JsonObject.Builder builder =
            JsonObject.builder()
                .put("type", "array")
                .put("items", schema(a.items()))
                .put("minItems", a.minItems())
                .put("maxItems", a.maxItems())
                .put("description", a.description());
        if (a.set()) {
          builder
              .put("uniqueItems", true)
              .put("x-fuzegate-set", "order-insensitive; sorted when canonicalized");
        }
        yield builder.build();
      }
      case ObjectSpec o -> JsonObject.builder().put("$ref", reference(o)).build();
      case MapSpec m ->
          JsonObject.builder()
              .put("type", "object")
              .put("propertyNames", stringSchema(m.keys()))
              .put("additionalProperties", schema(m.values()))
              .put("maxProperties", m.maxEntries())
              .put("description", m.description())
              .build();
    };
  }

  private JsonObject objectSchema(ObjectSpec spec) {
    JsonObject.Builder properties = JsonObject.builder();
    spec.fields().values().forEach(f -> properties.put(f.name(), schema(f.type())));
    return JsonObject.builder()
        .put("type", "object")
        .put("description", spec.description())
        .put("additionalProperties", JsonBoolean.FALSE)
        .putArray("required", spec.requiredNames(), JsonString::new)
        .put("properties", properties.build())
        .build();
  }

  private static JsonObject stringSchema(StringSpec spec) {
    JsonObject.Builder builder = JsonObject.builder().put("type", "string");
    switch (spec.kind()) {
      case ENUM ->
          builder.put(
              "enum",
              new JsonArray(
                  spec.allowed().stream().map(v -> (JsonValue) new JsonString(v)).toList()));
      case CONSTANT -> builder.put("const", spec.allowed().get(0));
      case TEXT ->
          builder
              .put("maxLength", spec.maxCodePoints())
              .put(
                  "x-fuzegate-text",
                  "Must already be NFC; no C0/C1 controls except LF and TAB, bidi controls,"
                      + " U+200B, U+FEFF, U+2028 or U+2029. Never normalized by FuzeGate.");
      case IDENTIFIER ->
          builder
              .put("pattern", "^" + spec.pattern().pattern() + "$")
              .put("maxLength", spec.maxCodePoints())
              .put("x-fuzegate-identifier", "exact, case-sensitive ASCII; never normalized");
      case TIMESTAMP ->
          builder.put("pattern", "^" + spec.pattern().pattern() + "$").put("format", "date-time");
      case CURRENCY ->
          builder
              .put("pattern", "^" + spec.pattern().pattern() + "$")
              .put("x-fuzegate-currency", "ISO 4217 code with defined minor units");
      case PATTERN -> builder.put("pattern", "^" + spec.pattern().pattern() + "$");
    }
    return builder.put("description", spec.description()).build();
  }
}
