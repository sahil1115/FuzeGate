package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.IntentId;
import dev.fuzegate.contracts.model.Quantity;
import dev.fuzegate.contracts.model.ReceiptId;
import dev.fuzegate.contracts.model.ReceiptSource;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Instant;
import java.util.Optional;

/**
 * Outcome of one execution attempt. UNKNOWN is a first-class outcome: it is never converted into a
 * safe failure by time passing; only reconciliation with authoritative evidence resolves it.
 *
 * @param id receipt id
 * @param intent execution attempt
 * @param actionId action
 * @param actionDigest action digest
 * @param tenant tenant
 * @param task Task Contract version
 * @param lifecycleGeneration task lifecycle generation bound at intent commit
 * @param outcome SUCCEEDED, FAILED_NO_EFFECT or UNKNOWN
 * @param source provider response, reconciliation, or the executor's pre-send check
 * @param providerCorrelation provider correlation id; required for SUCCEEDED
 * @param providerReceiptDigest digest of the sanitized provider receipt, if any
 * @param measured measured usage, if reported
 * @param recordedAt recording time
 */
public record OutcomeReceipt(
    ReceiptId id,
    IntentId intent,
    ActionId actionId,
    Digest actionDigest,
    TenantId tenant,
    TaskBindingRef task,
    long lifecycleGeneration,
    ExecutionOutcome outcome,
    ReceiptSource source,
    Optional<ExternalRef> providerCorrelation,
    Optional<Digest> providerReceiptDigest,
    Optional<Quantity> measured,
    Instant recordedAt) {

  public static final String SCHEMA_VERSION = "fuzegate.outcome-receipt.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("OutcomeReceipt", "Outcome of one execution attempt; UNKNOWN is explicit.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("receipt_id", Types.identifier("Receipt id."))
          .required("intent_id", Types.identifier("Execution attempt."))
          .required("action_id", Types.identifier("Action id."))
          .required("action_digest", Types.digest("Action digest."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("task", TaskBindingRef.SCHEMA)
          .required("lifecycle_generation", Types.integer(1, Types.MAX_SAFE, "Task generation."))
          .required("outcome", Types.enumOf(ExecutionOutcome.class, "Outcome."))
          .required("source", Types.enumOf(ReceiptSource.class, "Receipt source."))
          .optional("provider_correlation_id", Types.identifier(128, "Provider correlation id."))
          .optional("provider_receipt_digest", Types.digest("Sanitized provider receipt digest."))
          .optional("measured", Quantity.SCHEMA)
          .required("recorded_at", Types.timestamp("Recording time."))
          .build();

  public OutcomeReceipt {
    Checks.present(id, "receipt_id");
    Checks.present(intent, "intent_id");
    Checks.present(actionId, "action_id");
    Checks.present(actionDigest, "action_digest");
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task");
    Checks.range(lifecycleGeneration, 1, Types.MAX_SAFE, "lifecycle_generation");
    Checks.present(outcome, "outcome");
    Checks.present(source, "source");
    Checks.present(providerCorrelation, "provider_correlation_id");
    Checks.present(providerReceiptDigest, "provider_receipt_digest");
    Checks.present(measured, "measured");
    Timestamps.requireMillis(Checks.present(recordedAt, "recorded_at"), "recorded_at");
    if (outcome == ExecutionOutcome.SUCCEEDED) {
      Checks.rule(
          providerCorrelation.isPresent(), "provider_correlation_id", "success needs correlation");
    }
    if (source == ReceiptSource.EXECUTOR_PRE_SEND_CHECK) {
      Checks.rule(
          outcome == ExecutionOutcome.FAILED_NO_EFFECT,
          "outcome",
          "a pre-send refusal can only record FAILED_NO_EFFECT");
    }
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("receipt_id", id.value())
        .put("intent_id", intent.value())
        .put("action_id", actionId.value())
        .put("action_digest", actionDigest.value())
        .put("tenant_id", tenant.value())
        .put("task", task.toJson())
        .put("lifecycle_generation", lifecycleGeneration)
        .put("outcome", outcome.wire())
        .put("source", source.wire())
        .putIfPresent("provider_correlation_id", providerCorrelation, Wire::id)
        .putIfPresent(
            "provider_receipt_digest", providerReceiptDigest, d -> new JsonString(d.value()))
        .putIfPresent("measured", measured, Quantity::toJson)
        .put("recorded_at", Timestamps.format(recordedAt))
        .build();
  }

  public static OutcomeReceipt fromFields(Fields f) {
    return new OutcomeReceipt(
        new ReceiptId(f.string("receipt_id")),
        new IntentId(f.string("intent_id")),
        new ActionId(f.string("action_id")),
        new Digest(f.string("action_digest")),
        new TenantId(f.string("tenant_id")),
        f.object("task", TaskBindingRef::fromFields),
        f.integer("lifecycle_generation"),
        f.enumValue("outcome", ExecutionOutcome.class),
        f.enumValue("source", ReceiptSource.class),
        f.optString("provider_correlation_id").map(ExternalRef::new),
        f.optString("provider_receipt_digest").map(Digest::new),
        f.optObject("measured", Quantity::fromFields),
        f.timestamp("recorded_at"));
  }
}
