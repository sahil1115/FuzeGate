package dev.fuzegate.evidence;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.Formats;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Builds one signed checkpoint and its export segment from stored records (Phase 14). Pure: the
 * exporter supplies the records, the previous checkpoint and the basis digests, and records the
 * result in the database, which re-derives the range, hashes and batch digest before accepting it.
 */
public final class SegmentBuilder {

  static final Set<String> LIFECYCLE =
      Set.of(
          "TASK_CREATED",
          "TASK_ACTIVATED",
          "TASK_PAUSED",
          "TASK_RESUMED",
          "TASK_COMPLETED",
          "TASK_EXPIRED",
          "TASK_REVOKED",
          "TASK_VERSION_CHANGED");

  /**
   * The schema, configuration and policy basis a checkpoint binds.
   *
   * @param schemaDigest digest of the applied migrations (version and checksum)
   * @param configDigest digest of the evidence settings (domains, retention, assurance)
   * @param policyDigest digest of the tenant's latest policy activation per environment
   */
  public record Basis(String schemaDigest, String configDigest, String policyDigest) {}

  /**
   * The previous checkpoint of the stream.
   *
   * @param seq its checkpoint sequence
   * @param digest its digest
   */
  public record Previous(long seq, String digest) {}

  /**
   * A signed checkpoint and its segment.
   *
   * @param checkpoint the checkpoint body (canonical)
   * @param signature the signature object
   * @param digest the checkpoint digest
   * @param segmentText the segment to export (canonical JSON)
   */
  public record Built(
      JsonObject checkpoint, JsonObject signature, String digest, String segmentText) {

    /** The segment bytes to export (canonical UTF-8). */
    public byte[] segment() {
      return segmentText.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    public long seq() {
      return ((dev.fuzegate.contracts.json.JsonInteger)
              checkpoint.get("checkpoint_seq").orElseThrow())
          .value();
    }
  }

  private SegmentBuilder() {}

  /**
   * The non-sensitive scope disclosure of one contract version: its operations and environment,
   * without the objective or any resource identifier.
   */
  public static JsonObject disclosure(
      String taskId, long version, String contractDigest, String environment, byte[] contract) {
    JsonObject c = StrictJsonParser.parseObject(contract, ParseLimits.TRUSTED_RECORD);
    return JsonObject.builder()
        .put("schema_version", Formats.DISCLOSURE)
        .put("task_id", taskId)
        .put("contract_version", version)
        .put("contract_digest", contractDigest)
        .put("environment", environment)
        .put("allowed_operations", sorted(c, "allowed_operations"))
        .put("prohibited_operations", sorted(c, "prohibited_operations"))
        .build();
  }

  private static JsonArray sorted(JsonObject contract, String name) {
    TreeSet<String> values = new TreeSet<>();
    Optional<JsonValue> v = contract.get(name);
    if (v.isPresent() && v.get() instanceof JsonArray a) {
      for (JsonValue item : a.items()) {
        values.add(((JsonString) item).value());
      }
    }
    return new JsonArray(values.stream().map(s -> (JsonValue) new JsonString(s)).toList());
  }

  /**
   * Builds and signs the checkpoint over {@code stream[from-1 .. to-1]}.
   *
   * @param stream every record of the stream from sequence 1 up to at least {@code to}
   * @param from first sequence number covered
   * @param to last sequence number covered
   * @param previous the stream's previous checkpoint, if any
   * @param basis the basis digests
   * @param disclosures scope disclosures for the versions recorded in this range
   * @param signer the exporter's checkpoint signing key
   * @param issuedAt when the checkpoint is issued (truncated to milliseconds)
   */
  public static Built build(
      List<StoredRecord> stream,
      long from,
      long to,
      Optional<Previous> previous,
      Basis basis,
      List<JsonObject> disclosures,
      CheckpointSigner signer,
      Instant issuedAt) {
    if (from < 1 || to < from || stream.size() < to) {
      throw new IllegalArgumentException("range outside the stream");
    }
    List<StoredRecord> range = stream.subList((int) from - 1, (int) to);
    StoredRecord first = range.getFirst();
    StoredRecord last = range.getLast();
    List<String> hashes = new ArrayList<>();
    for (StoredRecord r : range) {
      hashes.add(r.hash());
    }
    List<JsonValue> disclosed = new ArrayList<>(disclosures);
    JsonObject.Builder c =
        JsonObject.builder()
            .put("schema_version", Formats.CHECKPOINT)
            .put("signature_domain", DigestDomain.EVIDENCE_BATCH_ROOT_SIGNATURE.tag())
            .put("tenant_id", first.tenant())
            .put("stream_kind", first.kind())
            .put("stream_id", first.stream())
            .put("checkpoint_seq", previous.map(p -> p.seq() + 1).orElse(1L))
            .put(
                "prev_checkpoint_digest", previous.map(Previous::digest).orElse(Crypto.ZERO_DIGEST))
            .put("seq_from", from)
            .put("seq_to", to)
            .put("record_count", to - from + 1)
            .put("first_prev_hash", first.prevHash())
            .put("head_hash", last.hash())
            .put("records_digest", Crypto.batchDigest(hashes))
            .put(
                "disclosures_digest",
                Crypto.digest(DigestDomain.EVIDENCE_DISCLOSURE, new JsonArray(disclosed)))
            .put("evidence_schema_version", Formats.RECORD)
            .put("schema_digest", basis.schemaDigest())
            .put("config_digest", basis.configDigest())
            .put("policy_digest", basis.policyDigest())
            .put("key_id", signer.keyId())
            .put("issued_at", issuedAt.truncatedTo(ChronoUnit.MILLIS).toString());
    if (first.kind().equals("TASK")) {
      c.put("task_id", first.stream());
      StoredRecord lifecycle = null;
      for (StoredRecord r : stream.subList(0, (int) to)) {
        if (LIFECYCLE.contains(r.type())) {
          lifecycle = r;
        }
      }
      if (lifecycle != null) {
        c.put("task_lifecycle_state", lifecycle.string("lifecycle_state").orElseThrow())
            .put(
                "task_lifecycle_generation",
                lifecycle.integer("lifecycle_generation").orElseThrow())
            .put("task_contract_version", lifecycle.integer("contract_version").orElseThrow())
            .put("task_contract_digest", lifecycle.string("contract_digest").orElseThrow());
      }
    }
    JsonObject checkpoint = c.build();
    JsonObject signature = signer.signature(DigestDomain.EVIDENCE_BATCH_ROOT_SIGNATURE, checkpoint);
    return assemble(checkpoint, signature, range, disclosures);
  }

  /**
   * The segment of an already signed checkpoint: re-assembling a recorded checkpoint gives the same
   * bytes, so an export interrupted after the database recorded it can be completed idempotently.
   */
  public static Built assemble(
      JsonObject checkpoint,
      JsonObject signature,
      List<StoredRecord> range,
      List<JsonObject> disclosures) {
    List<JsonValue> records = new ArrayList<>();
    for (StoredRecord r : range) {
      records.add(r.toExport());
    }
    JsonObject segment =
        JsonObject.builder()
            .put("schema_version", Formats.SEGMENT)
            .put("checkpoint", checkpoint)
            .put("signature", signature)
            .put("records", new JsonArray(records))
            .put("disclosures", new JsonArray(new ArrayList<JsonValue>(disclosures)))
            .build();
    return new Built(
        checkpoint,
        signature,
        Crypto.digest(DigestDomain.EVIDENCE_CHECKPOINT, checkpoint),
        CanonicalJson.string(segment));
  }
}
