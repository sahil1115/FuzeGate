package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.GrantId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.ReservationId;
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
 * Execution binding the executor verifies immediately before dispatch (Phase 8): action digest,
 * task version, mutable security state, executor, reservation, the consumed grant (if approval was
 * required) and the stable provider idempotency key. A missing or stale prerequisite fails closed.
 *
 * @param actionId action
 * @param actionDigest action digest
 * @param tenant tenant
 * @param task Task Contract version
 * @param state mutable security state at intent commit
 * @param executor executor that may dispatch
 * @param reservation reservation covering the effect
 * @param grant consumed approval grant, if approval was required
 * @param approvalEnvelopeDigest digest of the approval envelope; present exactly with a grant
 * @param providerIdempotencyKey stable downstream idempotency key (reused on every retry)
 * @param notAfter latest dispatch time
 */
public record ExecutionEnvelope(
    ActionId actionId,
    Digest actionDigest,
    TenantId tenant,
    TaskBindingRef task,
    MutableStateBinding state,
    ExecutorId executor,
    ReservationId reservation,
    Optional<GrantId> grant,
    Optional<Digest> approvalEnvelopeDigest,
    IdempotencyKey providerIdempotencyKey,
    Instant notAfter) {

  public static final String SCHEMA_VERSION = "fuzegate.execution-envelope.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ExecutionEnvelope", "Execution binding checked before dispatch.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("action_id", Types.identifier("Action id."))
          .required("action_digest", Types.digest("Action digest."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("task", TaskBindingRef.SCHEMA)
          .required("state", MutableStateBinding.SCHEMA)
          .required("executor_id", Types.identifier("Executor."))
          .required("reservation_id", Types.identifier("Reservation."))
          .optional("grant_id", Types.identifier("Consumed approval grant."))
          .optional("approval_envelope_digest", Types.digest("Approval envelope digest."))
          .required(
              "provider_idempotency_key",
              Types.identifier(128, "Stable downstream idempotency key."))
          .required("not_after", Types.timestamp("Latest dispatch time."))
          .build();

  public ExecutionEnvelope {
    Checks.present(actionId, "action_id");
    Checks.present(actionDigest, "action_digest");
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task");
    Checks.present(state, "state");
    Checks.present(executor, "executor_id");
    Checks.present(reservation, "reservation_id");
    Checks.present(grant, "grant_id");
    Checks.present(approvalEnvelopeDigest, "approval_envelope_digest");
    Checks.rule(
        grant.isPresent() == approvalEnvelopeDigest.isPresent(),
        "approval_envelope_digest",
        "present exactly when a grant is bound");
    Checks.present(providerIdempotencyKey, "provider_idempotency_key");
    Timestamps.requireMillis(Checks.present(notAfter, "not_after"), "not_after");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("action_id", actionId.value())
        .put("action_digest", actionDigest.value())
        .put("tenant_id", tenant.value())
        .put("task", task.toJson())
        .put("state", state.toJson())
        .put("executor_id", executor.value())
        .put("reservation_id", reservation.value())
        .putIfPresent("grant_id", grant, Wire::id)
        .putIfPresent(
            "approval_envelope_digest", approvalEnvelopeDigest, d -> new JsonString(d.value()))
        .put("provider_idempotency_key", providerIdempotencyKey.value())
        .put("not_after", Timestamps.format(notAfter))
        .build();
  }

  public Digest digest() {
    return Digests.of(
        state.replyBinding().isPresent()
            ? DigestDomain.REPLY_EXECUTION_ENVELOPE
            : DigestDomain.EXECUTION_ENVELOPE,
        toJson());
  }

  public static ExecutionEnvelope fromFields(Fields f) {
    return new ExecutionEnvelope(
        new ActionId(f.string("action_id")),
        new Digest(f.string("action_digest")),
        new TenantId(f.string("tenant_id")),
        f.object("task", TaskBindingRef::fromFields),
        f.object("state", MutableStateBinding::fromFields),
        new ExecutorId(f.string("executor_id")),
        new ReservationId(f.string("reservation_id")),
        f.optString("grant_id").map(GrantId::new),
        f.optString("approval_envelope_digest").map(Digest::new),
        new IdempotencyKey(f.string("provider_idempotency_key")),
        f.timestamp("not_after"));
  }
}
