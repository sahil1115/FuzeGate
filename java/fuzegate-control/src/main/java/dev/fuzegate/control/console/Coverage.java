package dev.fuzegate.control.console;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import java.util.List;

/**
 * The coverage status the console shows (Phase 13), mirroring {@code docs/coverage-matrix.md}. A
 * surface that is not listed as implemented is UNSUPPORTED and denied, never "protected". This is a
 * statement from the server, not something the browser decides; it grants nothing.
 */
public final class Coverage {

  private record Surface(String surface, String status, String basis) {}

  private static final List<Surface> SURFACES =
      List.of(
          new Surface(
              "support.read",
              "IMPLEMENTED_LOCAL",
              "Task-scoped read through the executor; ENV-LOCAL component and ENV-CONTAIN tests."),
          new Surface(
              "refund.create",
              "IMPLEMENTED_LOCAL_DISPATCH_DISABLED",
              "Exact-action approval, budgets, durable intent and fence; public sensitive"
                  + " dispatch disabled."),
          new Surface(
              "customer.reply",
              "IMPLEMENTED_LOCAL_DISPATCH_DISABLED",
              "Synthetic narrow sink with release checks; public sensitive dispatch disabled."),
          new Surface(
              "model.generate", "UNSUPPORTED", "Unregistered; live path disabled (H-7 open)."),
          new Surface("approval_console", "PROTOTYPE_PARTIAL", "Phase 13 local prototype."),
          new Surface("shell", "UNSUPPORTED", "Denied."),
          new Surface("arbitrary_code", "UNSUPPORTED", "Denied."),
          new Surface("files", "UNSUPPORTED", "Denied."),
          new Surface("browser", "UNSUPPORTED", "Denied."),
          new Surface("generic_network_egress", "UNSUPPORTED", "Denied."),
          new Surface("mcp_tools", "UNSUPPORTED", "Denied."),
          new Surface("delegation_child_runs", "UNSUPPORTED", "Denied."),
          new Surface("persistent_memory_writes", "UNSUPPORTED", "Denied."),
          new Surface("scheduling", "UNSUPPORTED", "Denied."),
          new Surface("modify_self", "UNSUPPORTED", "Denied."),
          new Surface("real_provider_activation", "BLOCKED", "Until Checkpoint F2 GO."));

  private Coverage() {}

  public static JsonObject json() {
    return JsonObject.builder()
        .put("source", "docs/coverage-matrix.md")
        .put(
            "surfaces",
            new JsonArray(
                SURFACES.stream()
                    .map(
                        s ->
                            (JsonValue)
                                JsonObject.builder()
                                    .put("surface", s.surface())
                                    .put("status", s.status())
                                    .put("basis", s.basis())
                                    .build())
                    .toList()))
        .build();
  }
}
