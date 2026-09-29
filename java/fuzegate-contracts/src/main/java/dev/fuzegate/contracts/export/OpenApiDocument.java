package dev.fuzegate.contracts.export;

import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.action.AgentErrorCode;
import dev.fuzegate.contracts.action.ErrorResponse;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.read.SupportReadResult;
import dev.fuzegate.contracts.schema.JsonSchemaExporter;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.contracts.task.AssignedTasks;
import java.util.List;

/**
 * OpenAPI 3.1 description of the agent-facing broker contract, the source the Phase 15 agent SDKs
 * are built and tested against. Implemented in running services: support.read (Phase 3), action
 * status polling (Phase 10) and assigned-task status (Phase 15). Sensitive public dispatch is
 * disabled, so every running service answers refund.create and customer.reply with 403
 * ACTION_NOT_ENABLED; those transactions run only in private test harnesses. Nothing here can
 * dispatch an effect, and the document carries no grant, envelope or internal route.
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
                .put("version", "0.15.0")
                .put(
                    "description",
                    "Agent-facing contract of the FuzeGate Action Broker. The agent proposes;"
                        + " FuzeGate authorizes and executes. Agent SDKs are thin clients of this"
                        + " contract and never an authority: removing them changes nothing.")
                .build())
        .put("jsonSchemaDialect", JsonSchemaExporter.DIALECT)
        .put(
            "x-fuzegate-implementation-status",
            "NOT_IMPLEMENTED for sensitive effects in running services: public dispatch is"
                + " disabled, so refund.create and customer.reply are answered 403"
                + " ACTION_NOT_ENABLED (their transactions run only in private test harnesses)."
                + " Implemented: support.read, action status polling and assigned-task status."
                + " model.generate is not a registered operation.")
        .put(
            "security",
            new JsonArray(
                List.of(
                    JsonObject.builder()
                        .put("workloadIdentity", new JsonArray(List.of()))
                        .build())))
        .put("paths", paths())
        .put("x-fuzegate-agent-error-codes", errorCodes())
        .put(
            "x-fuzegate-status-reason-codes",
            new JsonArray(
                ActionStatusView.REASON_CODES.stream()
                    .map(c -> (JsonValue) new JsonString(c))
                    .toList()))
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
                                    "Short-lived (at most 15 minutes), broker-audience"
                                        + " (fuzegate-broker) workload identity. Grants no"
                                        + " downstream authority.")
                                .build())
                        .build())
                .build())
        .build();
  }

  /** The catalogue of agent-facing error codes ({@link AgentErrorCode}). */
  private static JsonArray errorCodes() {
    return new JsonArray(
        AgentErrorCode.catalogue().stream()
            .map(
                e ->
                    (JsonValue)
                        JsonObject.builder()
                            .put("code", e.code())
                            .put("status", e.status())
                            .put("category", e.category().name())
                            .build())
            .toList());
  }

  private static JsonObject paths() {
    JsonObject propose =
        JsonObject.builder()
            .put("operationId", "proposeAction")
            .put(
                "summary",
                "Propose an action. A support.read is answered at once; a state-changing"
                    + " proposal records an action the caller polls. A replayed idempotency key"
                    + " returns the recorded action and never executes again. The response never"
                    + " contains approval grants or credentials.")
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
                    .put(
                        "200",
                        JsonObject.builder()
                            .put(
                                "description",
                                "A served support.read, or the recorded action of a replayed"
                                    + " idempotency key (not executed again).")
                            .put(
                                "content",
                                json(
                                    JsonObject.builder()
                                        .put(
                                            "oneOf",
                                            new JsonArray(
                                                List.<JsonValue>of(
                                                    JsonSchemaExporter.ref(
                                                        REF, SupportReadResult.SCHEMA),
                                                    JsonSchemaExporter.ref(
                                                        REF, ActionStatusView.SCHEMA))))
                                        .build()))
                            .build())
                    .put(
                        "202",
                        response(
                            "A new state-changing action was recorded; poll its status.",
                            ActionStatusView.SCHEMA))
                    .put(
                        "400",
                        response(
                            "Rejected input (stable ViolationCode, including DOCUMENT_TOO_LARGE)."
                                + " Nothing was recorded.",
                            ErrorResponse.SCHEMA))
                    .put(
                        "401",
                        response(
                            "Missing, invalid, expired, revoked or contained workload identity.",
                            ErrorResponse.SCHEMA))
                    .put(
                        "403",
                        response(
                            "Denied with a sanitized code; TASK_* codes are task-specific.",
                            ErrorResponse.SCHEMA))
                    .put("404", response("support.read resource not found.", ErrorResponse.SCHEMA))
                    .put(
                        "409",
                        response(
                            "Idempotency key reused with a different request.",
                            ErrorResponse.SCHEMA))
                    .put(
                        "429",
                        response(
                            "Rate limited before the body is read; nothing was recorded.",
                            ErrorResponse.SCHEMA))
                    .put(
                        "502",
                        response(
                            "The protected system failed the read; nothing was released.",
                            ErrorResponse.SCHEMA))
                    .put(
                        "503",
                        response(
                            "A dependency is unavailable and FuzeGate failed closed. A"
                                + " state-changing action may have been recorded: resend the"
                                + " same request with the same idempotency key.",
                            ErrorResponse.SCHEMA))
                    .build())
            .build();
    JsonObject status =
        JsonObject.builder()
            .put("operationId", "getActionStatus")
            .put(
                "summary",
                "Poll an action's execution and response-release status. The result is present"
                    + " only while the response is released and current release rules still"
                    + " permit it; every poll checks again. Polling never continues an action.")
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
                    .put("401", response("No valid workload identity.", ErrorResponse.SCHEMA))
                    .put(
                        "404",
                        response(
                            "Unknown action (or not visible to this workload).",
                            ErrorResponse.SCHEMA))
                    .put(
                        "503",
                        response(
                            "Status is unavailable; FuzeGate failed closed.", ErrorResponse.SCHEMA))
                    .build())
            .build();
    JsonObject tasks =
        JsonObject.builder()
            .put("operationId", "getAssignedTasks")
            .put(
                "summary",
                "The tasks trusted infrastructure assigned to the caller's run, with their current"
                    + " lifecycle state. Read only; a task reference is a lookup hint and never"
                    + " authority. There is no agent route to activate, change or renew a task.")
            .put(
                "responses",
                JsonObject.builder()
                    .put("200", response("Assigned tasks.", AssignedTasks.SCHEMA))
                    .put("401", response("No valid workload identity.", ErrorResponse.SCHEMA))
                    .put(
                        "503",
                        response(
                            "Task state is unavailable; FuzeGate failed closed.",
                            ErrorResponse.SCHEMA))
                    .build())
            .build();
    return JsonObject.builder()
        .put("/v1/actions", JsonObject.builder().put("post", propose).build())
        .put("/v1/actions/{action_id}", JsonObject.builder().put("get", status).build())
        .put("/v1/tasks", JsonObject.builder().put("get", tasks).build())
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
