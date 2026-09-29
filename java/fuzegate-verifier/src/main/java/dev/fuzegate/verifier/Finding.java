package dev.fuzegate.verifier;

import dev.fuzegate.contracts.json.JsonObject;

/**
 * One verification failure or discrepancy.
 *
 * @param code what failed
 * @param stream the stream it was found in ({@code KIND/id}), or {@code -} for export-wide findings
 * @param seq the record or checkpoint sequence it concerns (0 when not applicable)
 * @param detail a short human explanation (never evidence content)
 */
public record Finding(Code code, String stream, long seq, String detail) {

  /** Failure codes. Every one of them makes the verdict FAILED. */
  public enum Code {
    // Input form
    MALFORMED,
    // Checkpoints
    WRONG_TENANT,
    WRONG_STREAM,
    CHECKPOINT_GAP,
    DUPLICATE_CHECKPOINT,
    CHECKPOINT_CHAIN_BROKEN,
    SIGNING_KEY_UNTRUSTED,
    SIGNING_KEY_NOT_VALID,
    SIGNATURE_INVALID,
    CHECKPOINT_TIME_REGRESSION,
    // Records
    SEQUENCE_GAP,
    DUPLICATE_SEQUENCE,
    REORDERED,
    PREVIOUS_HASH_MISMATCH,
    NOT_CANONICAL,
    BODY_MISMATCH,
    HASH_MISMATCH,
    RANGE_MISMATCH,
    RECORDS_DIGEST_MISMATCH,
    DISCLOSURES_DIGEST_MISMATCH,
    // Witness
    WITNESS_UNTRUSTED,
    WITNESS_COSIGNATURE_INVALID,
    WITNESS_MISMATCH,
    TRUNCATED,
    STREAM_MISSING,
    // Task binding
    TASK_BINDING_MISSING,
    TASK_BINDING_MISMATCH,
    TASK_VERSION_UNRECORDED,
    CONTRACT_BINDING_MISMATCH,
    ACTION_BINDING_CHANGED,
    LIFECYCLE_BROKEN,
    EFFECT_OUTSIDE_ACTIVE_TASK,
    OPERATION_OUTSIDE_TASK_SCOPE,
    DISCLOSURE_MISSING,
    DISCLOSURE_MISMATCH,
    // Payloads
    PAYLOAD_TAMPERED,
    PAYLOAD_DIGEST_MISMATCH,
    // Provider correlation
    PROVIDER_RECORD_MISSING,
    PROVIDER_CONTRADICTS_RECEIPT,
    UNEXPLAINED_PROVIDER_EFFECT
  }

  JsonObject toJson() {
    return JsonObject.builder()
        .put("code", code.name())
        .put("stream", stream)
        .put("seq", seq)
        .put("detail", detail)
        .build();
  }
}
