package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.IntentId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Instant;

/**
 * Durable pre-dispatch intent (INV-08): committed, with acknowledgement, before any external
 * effect. Crash recovery reuses the same intent (execution attempt) and provider idempotency key.
 *
 * @param id intent id (= execution attempt id)
 * @param envelope execution envelope
 * @param envelopeDigest digest of the envelope; must match on construction
 * @param attemptNumber attempt number for this action (1..16)
 * @param committedAt commit time
 */
public record ExecutionIntent(
    IntentId id,
    ExecutionEnvelope envelope,
    Digest envelopeDigest,
    long attemptNumber,
    Instant committedAt) {

  public static final String SCHEMA_VERSION = "fuzegate.execution-intent.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ExecutionIntent", "Durable intent committed before any external effect.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("intent_id", Types.identifier("Intent (execution attempt) id."))
          .required("envelope", ExecutionEnvelope.SCHEMA)
          .required("envelope_digest", Types.digest("Execution envelope digest."))
          .required("attempt_number", Types.integer(1, 16, "Attempt number."))
          .required("committed_at", Types.timestamp("Commit time."))
          .build();

  public ExecutionIntent {
    Checks.present(id, "intent_id");
    Checks.present(envelope, "envelope");
    Checks.present(envelopeDigest, "envelope_digest");
    if (!envelope.digest().equals(envelopeDigest)) {
      throw new ContractViolation(
          ViolationCode.DIGEST_MISMATCH, "/envelope_digest", "envelope digest does not match");
    }
    Checks.range(attemptNumber, 1, 16, "attempt_number");
    Timestamps.requireMillis(Checks.present(committedAt, "committed_at"), "committed_at");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("intent_id", id.value())
        .put("envelope", envelope.toJson())
        .put("envelope_digest", envelopeDigest.value())
        .put("attempt_number", attemptNumber)
        .put("committed_at", Timestamps.format(committedAt))
        .build();
  }

  public static ExecutionIntent fromFields(Fields f) {
    return new ExecutionIntent(
        new IntentId(f.string("intent_id")),
        f.object("envelope", ExecutionEnvelope::fromFields),
        new Digest(f.string("envelope_digest")),
        f.integer("attempt_number"),
        f.timestamp("committed_at"));
  }
}
