package dev.fuzegate.contracts.export;

import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.action.ErrorResponse;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.schema.JsonSchemaExporter;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;

/**
 * OpenAPI 3.1 description of the agent-facing broker contract. It is a CONTRACT ONLY: no route is
 * implemented in Phase 2 (reads arrive in Phase 3, the full transaction in Phase 10), and nothing
 * in it can dispatch an effect.
 */
public final class OpenApiDocument {

  private static final String REF = "#/components/schemas/";

  private OpenApiDocument() {}

  public static JsonObject build() {
    JsonObject.Builder schemas = JsonObject.builder();
    JsonSchemaExporter.definitions(ContractCatalog.apiSchemas(), REF).forEach(schemas::put);
    schemas.put(
        "ActionProposal",
        JsonObject.builder()
            .put(
                "oneOf",
                new JsonArray(
                    ActionProposal.schemas().stream()
                        .map(s -> (JsonValue) JsonSchemaExporter.ref(REF, s))
                        .toList()))
            .put("description", "UNTRUSTED agent proposal; one variant per registered operation.")
            .build());

    return JsonObject.builder()
        .put("openapi", "3.1.0")
        .put(
            "info",
            JsonObject.builder()
                .put("title", "FuzeGate Broker API (contract)")
                .put("version", "0.1.0-phase2")
                .put(
                    "description",
                    "Agent-facing contract of the FuzeGate Action Broker. The agent proposes;"
                        + " FuzeGate authorizes and executes. NOT IMPLEMENTED in Phase 2.")
                .build())
        .put("jsonSchemaDialect", JsonSchemaExporter.DIALECT)
        .put(
            "x-fuzegate-implementation-status",
            "NOT_IMPLEMENTED: routes arrive in Phase 3 (support.read) and Phase 10 (full"
                + " transaction). Sensitive dispatch is disabled.")
        .put(
            "security",
            new JsonArray(
                List.of(
                    JsonObject.builder()
                        .put("workloadIdentity", new JsonArray(List.of()))
                        .build())))
        .put("paths", paths())
        .put(
            "components",
            JsonObject.builder()
                .put("schemas", schemas.build())
                .put(
                    "securitySchemes",
                    JsonObject.builder()
                        .put(
                            "workloadIdentity",
                            JsonObject.builder()
                                .put("type", "http")
                                .put("scheme", "bearer")
                                .put("bearerFormat", "JWT")
                                .put(
                                    "description",
                                    "Short-lived, broker-audience workload identity (Phase 3)."
                                        + " Grants no downstream authority.")
                                .build())
                        .build())
                .build())
        .build();
  }

  private static JsonObject paths() {
    JsonObject propose =
        JsonObject.builder()
            .put("operationId", "proposeAction")
            .put(
                "summary",
                "Propose an action. Accepted proposals are evaluated asynchronously; the response"
                    + " never contains approval grants or credentials.")
            .put(
                "requestBody",
                JsonObject.builder()
                    .put("required", true)
                    .put(
                        "content",
                        json(JsonObject.builder().put("$ref", REF + "ActionProposal").build()))
                    .build())
            .put(
                "responses",
                JsonObject.builder()
                    .put("202", response("Accepted for evaluation.", ActionStatusView.SCHEMA))
                    .put(
                        "400",
                        response("Rejected input (stable ViolationCode).", ErrorResponse.SCHEMA))
                    .put(
                        "401",
                        response("Missing or invalid workload identity.", ErrorResponse.SCHEMA))
                    .put("403", response("Denied (sanitized reason).", ErrorResponse.SCHEMA))
                    .put(
                        "409",
                        response(
                            "Idempotency key reused with a different request.",
                            ErrorResponse.SCHEMA))
                    .put("413", response("Document too large.", ErrorResponse.SCHEMA))
                    .build())
            .build();
    JsonObject status =
        JsonObject.builder()
            .put("operationId", "getActionStatus")
            .put("summary", "Poll an action's execution and response-release status.")
            .put(
                "parameters",
                new JsonArray(
                    List.of(
                        JsonObject.builder()
                            .put("name", "action_id")
                            .put("in", "path")
                            .put("required", true)
                            .put(
                                "schema",
                                JsonObject.builder()
                                    .put("type", "string")
                                    .put(
                                        "pattern",
                                        "^" + Types.identifierPattern(64).pattern() + "$")
                                    .build())
                            .build())))
            .put(
                "responses",
                JsonObject.builder()
                    .put("200", response("Current status.", ActionStatusView.SCHEMA))
                    .put(
                        "404",
                        response(
                            "Unknown action (or not visible to this workload).",
                            ErrorResponse.SCHEMA))
                    .build())
            .build();
    return JsonObject.builder()
        .put("/v1/actions", JsonObject.builder().put("post", propose).build())
        .put("/v1/actions/{action_id}", JsonObject.builder().put("get", status).build())
        .build();
  }

  private static JsonObject response(String description, ObjectSpec schema) {
    return JsonObject.builder()
        .put("description", description)
        .put("content", json(JsonSchemaExporter.ref(REF, schema)))
        .build();
  }

  private static JsonObject json(JsonObject schema) {
    return JsonObject.builder()
        .put("application/json", JsonObject.builder().put("schema", schema).build())
        .build();
  }
}
