package dev.fuzegate.contracts.export;

import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.DurableEffect;
import dev.fuzegate.contracts.action.ErrorResponse;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.OutcomeReceipt;
import dev.fuzegate.contracts.action.Reservation;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.read.SupportReadResult;
import dev.fuzegate.contracts.schema.JsonSchemaExporter;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.task.AssignedTasks;
import dev.fuzegate.contracts.task.TaskBinding;
import dev.fuzegate.contracts.task.TaskChangeRequest;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLifecycleEvent;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The exported machine-readable contract catalog (JSON Schema 2020-12 files under contracts/). */
public final class ContractCatalog {

  private ContractCatalog() {}

  /** File name to schema document, in stable order. */
  public static Map<String, JsonObject> schemas() {
    Map<String, JsonObject> documents = new LinkedHashMap<>();
    documents.put(
        "action-proposal.v1.schema.json",
        JsonSchemaExporter.documentOneOf(
            "urn:fuzegate:schema:action-proposal:v1",
            "ActionProposal",
            "UNTRUSTED agent proposal (one variant per registered operation). Carries no authority;"
                + " identity, tenant, task assignment and all security facts are derived by FuzeGate.",
            ActionProposal.schemas(),
            ParseLimits.UNTRUSTED_INPUT));
    trusted(documents, "resolved-action.v1", ResolvedAction.SCHEMA);
    trusted(documents, "decision.v1", Decision.SCHEMA);
    trusted(documents, "approval-envelope.v1", ApprovalEnvelope.SCHEMA);
    trusted(documents, "approval-grant.v1", ApprovalGrant.SCHEMA);
    trusted(documents, "reservation.v1", Reservation.SCHEMA);
    trusted(documents, "execution-envelope.v1", ExecutionEnvelope.SCHEMA);
    trusted(documents, "execution-intent.v1", ExecutionIntent.SCHEMA);
    trusted(documents, "outcome-receipt.v1", OutcomeReceipt.SCHEMA);
    trusted(documents, "durable-effect.v1", DurableEffect.SCHEMA);
    trusted(documents, "task-contract.v1", TaskContract.SCHEMA);
    trusted(documents, "task-binding.v1", TaskBinding.SCHEMA);
    trusted(documents, "task-change-request.v1", TaskChangeRequest.SCHEMA);
    trusted(documents, "task-lifecycle-event.v1", TaskLifecycleEvent.SCHEMA);
    trusted(documents, "action-status.v1", ActionStatusView.SCHEMA);
    trusted(documents, "error.v1", ErrorResponse.SCHEMA);
    trusted(documents, "support-read-result.v1", SupportReadResult.SCHEMA);
    trusted(documents, "assigned-tasks.v1", AssignedTasks.SCHEMA);
    return documents;
  }

  private static void trusted(Map<String, JsonObject> documents, String name, ObjectSpec spec) {
    String[] parts = name.split("\\.", 2);
    documents.put(
        name + ".schema.json",
        JsonSchemaExporter.document(
            "urn:fuzegate:schema:" + parts[0] + ":" + parts[1], spec, ParseLimits.TRUSTED_RECORD));
  }

  /** Root specs referenced by the OpenAPI document. */
  static List<ObjectSpec> apiSchemas() {
    List<ObjectSpec> specs = new java.util.ArrayList<>(ActionProposal.schemas());
    specs.add(ActionStatusView.SCHEMA);
    specs.add(ErrorResponse.SCHEMA);
    specs.add(SupportReadResult.SCHEMA);
    specs.add(AssignedTasks.SCHEMA);
    return specs;
  }
}
